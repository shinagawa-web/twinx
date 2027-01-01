#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quic_drive::{
    Clock, Connection, ConnectionError, Driver, Endpoint, EndpointConfig, Incoming, ReadError, RecvMeta, RecvStream, ResetError,
    SendStream, ServerConfig, Socket, StoppedError, StreamId, Transmit, VarInt, WriteError, serve,
};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{ClientConfig, ConnectionHandle, DatagramEvent, Dir, Event, StreamEvent, TransportConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const IDLE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Wire {
    to_server: VecDeque<(SocketAddr, Vec<u8>)>,
    to_clients: Vec<(SocketAddr, Vec<u8>)>,
    room: Option<usize>,
    refused_sends: usize,
    refused: Option<Vec<u8>>,
    segments: usize,
    sends: Vec<(SocketAddr, usize)>,
    receives: usize,
    receive_cost: Duration,
    one_at_a_time: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

struct Time {
    now: Cell<Instant>,
    until: Cell<Option<Instant>>,
    waker: RefCell<Option<Waker>>,
}

struct TestSocket(Rc<RefCell<Wire>>, Rc<Time>);
struct TestClock(Rc<Time>);

fn server_addr() -> SocketAddr {
    "192.0.2.1:443".parse().unwrap()
}

impl Socket for TestSocket {
    fn poll_recv(&mut self, cx: &mut Context, bufs: &mut [IoSliceMut], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut wire = self.0.borrow_mut();
        let limit = if wire.one_at_a_time { 1 } else { bufs.len() };
        let n = limit.min(wire.to_server.len());
        if n == 0 {
            wire.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        for i in 0..n {
            let (addr, data) = wire.to_server.pop_front().unwrap();
            bufs[i][..data.len()].copy_from_slice(&data);
            meta[i] = RecvMeta { addr, len: data.len(), stride: data.len(), ecn: None, dst_ip: None };
        }
        wire.receives += 1;
        self.1.now.set(self.1.now.get() + wire.receive_cost);
        Poll::Ready(Ok(n))
    }

    fn poll_send(&mut self, cx: &mut Context, batch: &Transmit) -> Poll<io::Result<()>> {
        let mut wire = self.0.borrow_mut();
        match &mut wire.room {
            Some(0) => {
                wire.refused_sends += 1;
                wire.refused = Some(batch.contents.to_vec());
                wire.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Some(room) => *room -= 1,
            None => {}
        }
        if let Some(refused) = wire.refused.take() {
            assert!(refused == batch.contents);
        }
        let packets = batch.contents.chunks(batch.segment_size.unwrap_or(batch.contents.len()));
        wire.sends.push((batch.destination, packets.len()));
        for packet in packets {
            wire.to_clients.push((batch.destination, packet.to_vec()));
        }
        Poll::Ready(Ok(()))
    }

    fn segments(&self) -> usize {
        self.0.borrow().segments
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(server_addr())
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.0.now.get()
    }

    fn poll_until(&mut self, at: Option<Instant>, cx: &mut Context) -> Poll<()> {
        self.0.until.set(at);
        if at.is_some_and(|at| at <= self.0.now.get()) {
            return Poll::Ready(());
        }
        *self.0.waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Client {
    addr: SocketAddr,
    endpoint: quinn_proto::Endpoint,
    handle: ConnectionHandle,
    quic: quinn_proto::Connection,
    connected: bool,
    lost: Option<ConnectionError>,
    stopped: Vec<(StreamId, u64)>,
}

impl Client {
    fn new(port: u16, now: Instant, transport: Arc<TransportConfig>) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert()).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(transport);
        let mut endpoint = quinn_proto::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, quic) = endpoint.connect(now, config, server_addr(), "localhost").unwrap();
        Client { addr: SocketAddr::new("192.0.2.2".parse().unwrap(), port), endpoint, handle, quic, connected: false, lost: None, stopped: Vec::new() }
    }

    fn drive(&mut self, now: Instant, wire: &RefCell<Wire>) -> bool {
        let mine: Vec<_> = wire.borrow_mut().to_clients.extract_if(.., |(to, _)| *to == self.addr).collect();
        let mut moved = !mine.is_empty();
        let mut data = Vec::new();
        for (_, packet) in mine {
            let event = self.endpoint.handle(now, server_addr(), None, None, BytesMut::from(&packet[..]), &mut data);
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
                self.quic.handle_event(event);
            }
        }
        if self.quic.poll_timeout().is_some_and(|at| at <= now) {
            self.quic.handle_timeout(now);
        }
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Connected => self.connected = true,
                Event::ConnectionLost { reason } => self.lost = Some(reason),
                Event::Stream(StreamEvent::Stopped { id, error_code }) => self.stopped.push((id, error_code.into_inner())),
                _ => {}
            }
        }
        data.clear();
        while let Some(sent) = self.quic.poll_transmit(now, 1, &mut data) {
            moved = true;
            deliver(wire, self.addr, data[..sent.size].to_vec());
            data.clear();
        }
        moved
    }

    fn open(&mut self, dir: Dir) -> StreamId {
        self.quic.streams().open(dir).unwrap()
    }

    fn write(&mut self, id: StreamId, data: &[u8]) -> usize {
        match self.quic.send_stream(id).write(data) {
            Ok(n) => n,
            Err(quinn_proto::WriteError::Blocked) => 0,
            Err(error) => panic!("{error}"),
        }
    }

    fn read(&mut self, id: StreamId, into: &mut Vec<u8>) -> Option<Result<(), u64>> {
        let mut stream = self.quic.recv_stream(id);
        let mut chunks = stream.read(true).unwrap();
        let end = loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => into.extend_from_slice(&chunk.bytes),
                Ok(None) => break Some(Ok(())),
                Err(quinn_proto::ReadError::Blocked) => break None,
                Err(quinn_proto::ReadError::Reset(code)) => break Some(Err(code.into_inner())),
            }
        };
        let _ = chunks.finalize();
        end
    }

    fn send(&mut self, dir: Dir, data: &[u8]) -> StreamId {
        let id = self.open(dir);
        assert_eq!(self.write(id, data), data.len());
        self.quic.send_stream(id).finish().unwrap();
        id
    }
}

fn deliver(wire: &RefCell<Wire>, from: SocketAddr, data: Vec<u8>) {
    let reader = {
        let mut wire = wire.borrow_mut();
        wire.to_server.push_back((from, data));
        wire.reader.take()
    };
    if let Some(waker) = reader {
        waker.wake();
    }
}

fn cert() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(include_bytes!("cert.pem")).unwrap()
}

fn server_config() -> ServerConfig {
    server_config_with(|_| {})
}

fn server_config_with(change: impl FnOnce(&mut TransportConfig)) -> ServerConfig {
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("key.pem")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert()], key)
        .unwrap();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(IDLE.try_into().unwrap()));
    change(&mut transport);
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    config.transport_config(Arc::new(transport));
    config
}

struct World {
    wire: Rc<RefCell<Wire>>,
    time: Rc<Time>,
    driver: Driver<TestSocket, TestClock>,
    wakes: Arc<Wakes>,
    seen: usize,
    done: bool,
    clients: Vec<Client>,
}

impl World {
    fn new(config: ServerConfig, clients: u16) -> (Endpoint, World) {
        World::with_clients(config, clients, |_| {})
    }

    fn with_clients(config: ServerConfig, clients: u16, change: impl FnOnce(&mut TransportConfig)) -> (Endpoint, World) {
        let mut transport = TransportConfig::default();
        change(&mut transport);
        let transport = Arc::new(transport);
        let wire = Rc::new(RefCell::new(Wire { segments: 10, ..Wire::default() }));
        let time = Rc::new(Time { now: Cell::new(Instant::now()), until: Cell::new(None), waker: RefCell::new(None) });
        let (endpoint, driver) =
            serve(EndpointConfig::default(), config, TestSocket(wire.clone(), time.clone()), TestClock(time.clone()));
        let clients = (0..clients).map(|i| Client::new(1000 + i, time.now.get(), transport.clone())).collect();
        let mut world = World { wire, time, driver, wakes: Arc::default(), seen: 0, done: false, clients };
        world.poll_driver();
        (endpoint, world)
    }

    fn woken(&self) -> bool {
        self.wakes.0.load(Ordering::Relaxed) > self.seen
    }

    fn poll_driver(&mut self) {
        self.seen = self.wakes.0.load(Ordering::Relaxed);
        let waker = Waker::from(self.wakes.clone());
        if let Poll::Ready(result) = Pin::new(&mut self.driver).poll(&mut Context::from_waker(&waker)) {
            result.unwrap();
            self.done = true;
        }
    }

    fn settle(&mut self) {
        for _ in 0..1000 {
            let mut moved = false;
            if self.woken() && !self.done {
                self.poll_driver();
                moved = true;
            }
            for client in &mut self.clients {
                moved |= client.drive(self.time.now.get(), &self.wire);
            }
            if !moved {
                return;
            }
        }
        panic!("the world does not come to rest");
    }

    fn advance(&mut self, by: Duration) {
        let end = self.time.now.get() + by;
        while self.time.now.get() < end {
            let step = (self.time.now.get() + Duration::from_millis(100)).min(end);
            self.time.now.set(step);
            if self.time.until.get().is_some_and(|at| at <= step)
                && let Some(waker) = self.time.waker.borrow_mut().take()
            {
                waker.wake();
            }
            self.settle();
        }
    }
}

fn poll<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn ready<F: Future>(future: F) -> F::Output {
    match poll(future) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("still pending"),
    }
}

fn next(endpoint: &Endpoint) -> Incoming {
    ready(endpoint.accept()).unwrap()
}

#[test]
fn a_handshake_completes_and_both_sides_see_it() {
    let (endpoint, mut world) = World::new(server_config(), 1);
    let waiter = Arc::new(Wakes::default());
    let waker = Waker::from(waiter.clone());
    let mut cx = Context::from_waker(&waker);
    let mut accept = Box::pin(endpoint.accept());
    assert!(accept.as_mut().poll(&mut cx).is_pending());
    world.settle();
    assert_eq!(waiter.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Some(incoming)) = accept.as_mut().poll(&mut cx) else { panic!("nothing to accept") };
    let addr = world.clients[0].addr;
    assert_eq!(incoming.remote_address(), addr);
    let mut connecting = pin!(incoming.accept().unwrap());
    assert!(connecting.as_mut().poll(&mut cx).is_pending());
    assert!(!world.clients[0].connected);
    world.settle();
    assert!(world.clients[0].connected);
    assert_eq!(waiter.0.load(Ordering::Relaxed), 2);
    let Poll::Ready(Ok(connection)) = connecting.as_mut().poll(&mut cx) else { panic!("not connected") };
    assert_eq!(connection.remote_address(), addr);
    assert!(connection.close_reason().is_none());
}

#[test]
fn several_connections_are_served_at_once() {
    let (endpoint, mut world) = World::new(server_config(), 5);
    world.settle();
    let connecting: Vec<_> = (0..5).map(|_| next(&endpoint).accept().unwrap()).collect();
    assert!(poll(endpoint.accept()).is_pending());
    world.settle();
    let connections: Vec<_> = connecting.into_iter().map(|c| ready(c).unwrap()).collect();
    for (connection, client) in connections.iter().zip(&world.clients) {
        assert!(client.connected);
        assert_eq!(connection.remote_address(), client.addr);
    }
    connections[2].close(VarInt::from_u32(7), b"enough");
    world.settle();
    for (i, client) in world.clients.iter().enumerate() {
        assert_eq!(client.lost.is_some(), i == 2);
        assert_eq!(connections[i].close_reason().is_some(), i == 2);
    }
    let Some(ConnectionError::ApplicationClosed(close)) = &world.clients[2].lost else { panic!("not closed by the server") };
    assert_eq!((close.error_code, &close.reason[..]), (VarInt::from_u32(7), &b"enough"[..]));
}

#[test]
fn a_silent_client_is_gone_after_the_idle_timeout() {
    let (endpoint, mut world) = World::new(server_config(), 1);
    world.settle();
    let connecting = next(&endpoint).accept().unwrap();
    world.settle();
    let connection = ready(connecting).unwrap();
    world.clients.clear();
    world.advance(IDLE - Duration::from_millis(200));
    assert!(connection.close_reason().is_none());
    assert!(poll(connection.closed()).is_pending());
    world.advance(Duration::from_millis(400));
    assert_eq!(ready(connection.closed()), ConnectionError::TimedOut);
    assert_eq!(world.time.until.get(), None);
    drop(endpoint);
    world.settle();
    assert!(world.done);
}

#[test]
fn a_datagram_after_pending_wakes_the_driver() {
    let (endpoint, mut world) = World::new(server_config(), 1);
    assert!(!world.woken());
    for _ in 0..3 {
        world.poll_driver();
        assert!(!world.woken());
    }
    let now = world.time.now.get();
    world.clients[0].drive(now, &world.wire);
    assert!(world.woken());
    world.poll_driver();
    assert!(!world.woken());
    let connecting = next(&endpoint).accept().unwrap();
    assert!(world.woken());
    world.poll_driver();
    assert!(!world.woken());
    assert!(world.clients[0].drive(now, &world.wire));
    assert!(world.woken());
    world.poll_driver();
    assert!(ready(connecting).is_ok());
}

#[test]
fn receiving_stops_after_its_time_and_the_driver_asks_for_another_turn() {
    let (_endpoint, mut world) = World::new(server_config(), 0);
    {
        let mut wire = world.wire.borrow_mut();
        wire.one_at_a_time = true;
        wire.receive_cost = Duration::from_micros(30);
    }
    for _ in 0..5 {
        deliver(&world.wire, "192.0.2.3:9".parse().unwrap(), vec![0; 30]);
    }
    let mut turns = Vec::new();
    while world.woken() {
        let before = world.wire.borrow().receives;
        world.poll_driver();
        turns.push(world.wire.borrow().receives - before);
    }
    assert_eq!(turns, [2, 1, 1, 1, 0]);
}

#[test]
fn no_more_connections_wait_than_the_configuration_allows() {
    let mut config = server_config();
    config.max_incoming(2);
    let (endpoint, mut world) = World::new(config, 3);
    world.settle();
    let first = [next(&endpoint), next(&endpoint)];
    assert!(poll(endpoint.accept()).is_pending());
    let held: Vec<_> = first.into_iter().map(|i| i.accept().unwrap()).collect();
    world.advance(Duration::from_secs(3));
    let last = next(&endpoint).accept().unwrap();
    world.settle();
    for connecting in held.into_iter().chain([last]) {
        assert!(ready(connecting).is_ok());
    }
    assert!(world.clients.iter().all(|c| c.connected));
}

#[test]
fn a_full_socket_keeps_one_batch_and_sends_it_when_there_is_room() {
    let (endpoint, mut world) = World::new(server_config(), 3);
    world.settle();
    let connecting: Vec<_> = (0..3).map(|_| next(&endpoint).accept().unwrap()).collect();
    world.wire.borrow_mut().room = Some(0);
    world.settle();
    assert_eq!(world.wire.borrow().refused_sends, 1);
    assert!(world.clients.iter().all(|c| !c.connected));
    for _ in 0..100 {
        let writer = {
            let mut wire = world.wire.borrow_mut();
            wire.room = Some(1);
            wire.writer.take()
        };
        let Some(writer) = writer else { break };
        writer.wake();
        world.settle();
    }
    assert!(world.clients.iter().all(|c| c.connected));
    for connecting in connecting {
        assert!(ready(connecting).is_ok());
    }
}

#[test]
fn a_dropped_incoming_is_refused() {
    let (endpoint, mut world) = World::new(server_config(), 1);
    world.settle();
    drop(next(&endpoint));
    world.settle();
    assert!(matches!(world.clients[0].lost, Some(ConnectionError::ConnectionClosed(_))));
    drop(endpoint);
    world.settle();
    assert!(world.done);
}

#[test]
fn dropping_every_handle_closes_the_connection_and_ends_the_driver() {
    let (endpoint, mut world) = World::new(server_config(), 1);
    world.settle();
    let connecting = next(&endpoint).accept().unwrap();
    world.settle();
    let connection = ready(connecting).unwrap();
    drop(endpoint);
    let other = connection.clone();
    drop(connection);
    world.settle();
    assert!(world.clients[0].lost.is_none());
    drop(other);
    world.settle();
    assert!(world.clients[0].lost.is_some());
    assert!(!world.done);
    world.advance(Duration::from_secs(5));
    assert!(world.done);
}

#[test]
fn a_dropped_driver_ends_what_waits_for_it() {
    let (endpoint, mut world) = World::new(server_config(), 2);
    world.settle();
    let waiting = next(&endpoint);
    let connecting = next(&endpoint).accept().unwrap();
    drop(world);
    assert!(ready(endpoint.accept()).is_none());
    assert!(matches!(ready(connecting), Err(ConnectionError::TransportError(_))));
    assert!(waiting.accept().is_err());
}

fn connected(config: ServerConfig) -> (Endpoint, Connection, World) {
    let (endpoint, mut world) = World::new(config, 1);
    world.settle();
    let connecting = next(&endpoint).accept().unwrap();
    world.settle();
    (endpoint, ready(connecting).unwrap(), world)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn read_ready(recv: &mut RecvStream, into: &mut Vec<u8>) -> bool {
    loop {
        match poll(recv.read_chunk(usize::MAX, true)) {
            Poll::Pending => return false,
            Poll::Ready(Ok(None)) => return true,
            Poll::Ready(Ok(Some(chunk))) => {
                assert_eq!(chunk.offset, into.len() as u64);
                into.extend_from_slice(&chunk.bytes);
            }
            Poll::Ready(Err(error)) => panic!("{error}"),
        }
    }
}

fn waiting<F: Future>(future: Pin<&mut F>) -> Arc<Wakes> {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    wakes
}

fn count(wakes: &Wakes) -> usize {
    wakes.0.load(Ordering::Relaxed)
}

#[test]
fn a_request_split_over_packets_is_read_whole_and_its_end_is_seen() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let request = pattern(8000);
    let mut accept = Box::pin(connection.accept_bi());
    let accepting = waiting(accept.as_mut());
    let id = world.clients[0].open(Dir::Bi);
    assert_eq!(world.clients[0].write(id, &request[..10]), 10);
    world.settle();
    assert_eq!(count(&accepting), 1);
    let (send, mut recv) = ready(accept).unwrap();
    assert_eq!((send.id(), recv.id()), (id, id));
    let mut read = Vec::new();
    assert!(!read_ready(&mut recv, &mut read));
    assert_eq!(read, request[..10]);
    let mut more = Box::pin(recv.read_chunk(100, true));
    let reading = waiting(more.as_mut());
    assert_eq!(world.clients[0].write(id, &request[10..]), request.len() - 10);
    world.clients[0].quic.send_stream(id).finish().unwrap();
    let now = world.time.now.get();
    world.clients[0].drive(now, &world.wire);
    assert!(world.wire.borrow().to_server.len() > 3);
    world.settle();
    assert_eq!(count(&reading), 1);
    let chunk = ready(more).unwrap().unwrap();
    assert_eq!((chunk.offset, chunk.bytes.len()), (10, 100));
    read.extend_from_slice(&chunk.bytes);
    assert!(read_ready(&mut recv, &mut read));
    assert_eq!(read, request);
    assert!(ready(recv.read_chunk(1, true)).unwrap().is_none());
    drop(recv);
    world.settle();
    assert!(world.clients[0].stopped.is_empty());
}

#[test]
fn a_reset_wakes_a_waiting_reader_with_its_code() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let ids = [world.clients[0].open(Dir::Bi), world.clients[0].open(Dir::Bi)];
    for id in ids {
        world.clients[0].write(id, b"part");
    }
    world.settle();
    let (_, mut first) = ready(connection.accept_bi()).unwrap();
    let (_, mut second) = ready(connection.accept_bi()).unwrap();
    assert!(!read_ready(&mut first, &mut Vec::new()));
    let mut read = Box::pin(first.read_chunk(usize::MAX, true));
    let reading = waiting(read.as_mut());
    let mut reset = Box::pin(second.received_reset());
    let resetting = waiting(reset.as_mut());
    for (id, code) in ids.into_iter().zip([7, 8]) {
        world.clients[0].quic.send_stream(id).reset(VarInt::from_u32(code)).unwrap();
    }
    world.settle();
    assert_eq!((count(&reading), count(&resetting)), (1, 1));
    assert!(matches!(ready(read), Err(ReadError::Reset(code)) if code == VarInt::from_u32(7)));
    assert_eq!(ready(first.received_reset()), Ok(Some(VarInt::from_u32(7))));
    assert_eq!(ready(reset), Ok(Some(VarInt::from_u32(8))));
    drop((first, second));
    world.settle();
    assert!(world.clients[0].stopped.is_empty());
}

#[test]
fn a_stop_reaches_the_client_with_its_code() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let id = world.clients[0].open(Dir::Bi);
    world.clients[0].write(id, b"part");
    world.settle();
    let (_, mut recv) = ready(connection.accept_bi()).unwrap();
    recv.stop(VarInt::from_u32(9)).unwrap();
    assert!(recv.stop(VarInt::from_u32(10)).is_err());
    assert!(ready(recv.read_chunk(1, true)).unwrap().is_none());
    drop(recv);
    world.settle();
    assert_eq!(world.clients[0].stopped, [(id, 9)]);
}

#[test]
fn a_stream_dropped_unread_is_stopped() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let id = world.clients[0].open(Dir::Uni);
    world.clients[0].write(id, b"part");
    world.settle();
    let recv = ready(connection.accept_uni()).unwrap();
    assert_eq!(recv.id(), id);
    world.settle();
    assert!(world.clients[0].stopped.is_empty());
    drop(recv);
    world.settle();
    assert_eq!(world.clients[0].stopped, [(id, 0)]);
}

#[test]
fn more_than_the_windows_is_read_to_its_end() {
    let (_endpoint, connection, mut world) = connected(server_config_with(|transport| {
        transport.stream_receive_window(VarInt::from_u32(10_000)).receive_window(VarInt::from_u32(15_000));
    }));
    let body = pattern(200_000);
    let id = world.clients[0].open(Dir::Bi);
    let mut sent = world.clients[0].write(id, &body);
    assert_eq!(sent, 10_000);
    world.settle();
    assert_eq!(world.clients[0].write(id, &body[sent..]), 0);
    let (_send, mut recv) = ready(connection.accept_bi()).unwrap();
    let mut read = Vec::new();
    assert!(!world.woken());
    assert!(!read_ready(&mut recv, &mut read));
    assert_eq!(read.len(), 10_000);
    assert!(world.woken());
    let mut ended = false;
    for _ in 0..200 {
        ended = read_ready(&mut recv, &mut read);
        if ended {
            break;
        }
        world.settle();
        let more = world.clients[0].write(id, &body[sent..]);
        sent += more;
        if more > 0 && sent == body.len() {
            world.clients[0].quic.send_stream(id).finish().unwrap();
        }
        world.settle();
    }
    assert!(ended);
    assert!(read == body);
}

#[test]
fn streams_are_accepted_in_order_and_read_in_any_order() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let bodies: Vec<_> = (0..5).map(|i| vec![i; 3000]).collect();
    let ids: Vec<_> = bodies.iter().map(|body| world.clients[0].send(Dir::Bi, body)).collect();
    let uni = world.clients[0].send(Dir::Uni, b"control");
    world.settle();
    let mut streams: Vec<_> = ids.iter().map(|_| ready(connection.accept_bi()).unwrap().1).collect();
    assert!(poll(connection.accept_bi()).is_pending());
    assert_eq!(streams.iter().map(RecvStream::id).collect::<Vec<_>>(), ids);
    for (recv, body) in streams.iter_mut().zip(&bodies).rev() {
        let mut read = Vec::new();
        assert!(read_ready(recv, &mut read));
        assert_eq!(&read, body);
    }
    let mut control = ready(connection.accept_uni()).unwrap();
    assert_eq!(control.id(), uni);
    let mut read = Vec::new();
    assert!(read_ready(&mut control, &mut read));
    assert_eq!(read, b"control");
}

#[test]
fn a_stream_read_to_its_end_makes_room_for_another() {
    let (_endpoint, connection, mut world) = connected(server_config_with(|transport| {
        transport.max_concurrent_uni_streams(VarInt::from_u32(2));
    }));
    for _ in 0..10 {
        world.clients[0].send(Dir::Uni, b"first");
        world.clients[0].send(Dir::Uni, b"second");
        assert!(world.clients[0].quic.streams().open(Dir::Uni).is_none());
        world.settle();
        for expected in [&b"first"[..], b"second"] {
            let mut recv = ready(connection.accept_uni()).unwrap();
            let mut read = Vec::new();
            assert!(read_ready(&mut recv, &mut read));
            assert_eq!(read, expected);
        }
        world.settle();
    }
}

#[test]
fn a_lost_connection_wakes_what_waits_for_streams_with_the_error() {
    for by_driver in [false, true] {
        let (_endpoint, connection, mut world) = connected(server_config());
        for _ in 0..2 {
            let id = world.clients[0].open(Dir::Bi);
            world.clients[0].write(id, b"part");
        }
        world.settle();
        let (_, mut first) = ready(connection.accept_bi()).unwrap();
        let (_, mut second) = ready(connection.accept_bi()).unwrap();
        assert!(!read_ready(&mut first, &mut Vec::new()));
        let mut read = Box::pin(first.read_chunk(usize::MAX, true));
        let mut reset = Box::pin(second.received_reset());
        let mut bi = Box::pin(connection.accept_bi());
        let mut uni = Box::pin(connection.accept_uni());
        let wakes = [waiting(read.as_mut()), waiting(reset.as_mut()), waiting(bi.as_mut()), waiting(uni.as_mut())];
        if by_driver {
            drop(world);
        } else {
            let now = world.time.now.get();
            world.clients[0].quic.close(now, VarInt::from_u32(3), (&b"gone"[..]).into());
            world.settle();
        }
        assert!(wakes.iter().all(|w| count(w) == 1));
        let error = connection.close_reason().unwrap();
        assert_eq!(matches!(error, ConnectionError::ApplicationClosed(_)), !by_driver);
        assert_eq!(ready(read).err(), Some(ReadError::ConnectionLost(error.clone())));
        assert_eq!(ready(reset), Err(ResetError::ConnectionLost(error.clone())));
        assert_eq!(ready(bi).err(), Some(error.clone()));
        assert_eq!(ready(uni).err(), Some(error));
    }
}

fn connected_to(clients: u16, change: impl FnOnce(&mut TransportConfig)) -> (Endpoint, Vec<Connection>, World) {
    let (endpoint, mut world) = World::with_clients(server_config(), clients, change);
    world.settle();
    let connecting: Vec<_> = (0..clients).map(|_| next(&endpoint).accept().unwrap()).collect();
    world.settle();
    let connections = connecting.into_iter().map(|c| ready(c).unwrap()).collect();
    (endpoint, connections, world)
}

fn answer_to(connection: &Connection, world: &mut World, client: usize) -> SendStream {
    let id = world.clients[client].send(Dir::Bi, b"GET /");
    world.settle();
    let (send, mut recv) = ready(connection.accept_bi()).unwrap();
    assert_eq!(send.id(), id);
    assert!(read_ready(&mut recv, &mut Vec::new()));
    send
}

struct Task {
    future: Pin<Box<dyn Future<Output = ()>>>,
    wakes: Arc<Wakes>,
    seen: Option<usize>,
    done: bool,
}

impl Task {
    fn new(future: impl Future<Output = ()> + 'static) -> Self {
        Task { future: Box::pin(future), wakes: Arc::default(), seen: None, done: false }
    }

    fn run(&mut self) {
        while !self.done && self.seen != Some(count(&self.wakes)) {
            self.seen = Some(count(&self.wakes));
            let waker = Waker::from(self.wakes.clone());
            self.done = self.future.as_mut().poll(&mut Context::from_waker(&waker)).is_ready();
        }
    }
}

fn fetch(world: &mut World, task: &mut Task, client: usize, id: StreamId) -> Vec<u8> {
    let mut read = Vec::new();
    for _ in 0..2000 {
        task.run();
        world.settle();
        if let Some(end) = world.clients[client].read(id, &mut read) {
            assert_eq!(end, Ok(()));
            assert!(task.done);
            return read;
        }
        world.advance(Duration::from_millis(5));
    }
    panic!("the answer does not end after {} bytes", read.len());
}

#[test]
fn a_megabyte_arrives_whole_however_it_is_written() {
    for window in [1_000_000, 10_000] {
        for way in 0..3 {
            let (_endpoint, connections, mut world) = connected_to(1, |transport| {
                transport.stream_receive_window(VarInt::from_u32(window));
            });
            let mut send = answer_to(&connections[0], &mut world, 0);
            let id = send.id();
            let body = Bytes::from(pattern(1 << 20));
            let data = body.clone();
            let mut task = Task::new(async move {
                match way {
                    0 => send.write_all(&data).await.unwrap(),
                    1 => send.write_chunk(data).await.unwrap(),
                    _ => {
                        let mut bufs = [data.slice(..5), data.slice(5..300_000), data.slice(300_000..)];
                        let (mut bytes, mut chunks) = (0, 0);
                        while chunks < bufs.len() {
                            let written = send.write_chunks(&mut bufs[chunks..]).await.unwrap();
                            bytes += written.bytes;
                            chunks += written.chunks;
                        }
                        assert_eq!(bytes, data.len());
                    }
                }
                send.finish().unwrap();
            });
            assert!(fetch(&mut world, &mut task, 0, id) == body);
        }
    }
}

#[test]
fn a_chunk_is_written_without_a_copy() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let mut send = answer_to(&connection, &mut world, 0);
    let chunk = Bytes::from(pattern(5000));
    ready(send.write_chunk(chunk.clone())).unwrap();
    assert!(!chunk.is_unique());
    world.settle();
    world.advance(Duration::from_millis(100));
    assert!(chunk.is_unique());
}

#[test]
fn a_socket_full_now_and_then_loses_nothing_of_two_answers() {
    for segments in [1, 10, 44] {
        let (_endpoint, connections, mut world) = connected_to(2, |_| {});
        world.wire.borrow_mut().segments = segments;
        let body = Bytes::from(pattern(1 << 20));
        let mut ids = Vec::new();
        let mut tasks = Vec::new();
        for (i, connection) in connections.iter().enumerate() {
            let mut send = answer_to(connection, &mut world, i);
            ids.push(send.id());
            let data = body.clone();
            tasks.push(Task::new(async move { send.write_chunk(data).await.unwrap() }));
        }
        let mut read = [Vec::new(), Vec::new()];
        let mut ended = [false; 2];
        world.wire.borrow_mut().room = Some(0);
        for round in 0..10_000 {
            tasks.iter_mut().for_each(Task::run);
            world.settle();
            let writer = {
                let mut wire = world.wire.borrow_mut();
                wire.room = Some(1 + round % 4);
                wire.writer.take()
            };
            match writer {
                Some(writer) => writer.wake(),
                None => world.advance(Duration::from_millis(5)),
            }
            world.settle();
            for i in 0..2 {
                ended[i] = ended[i] || world.clients[i].read(ids[i], &mut read[i]).is_some();
            }
            if ended == [true; 2] {
                break;
            }
        }
        assert_eq!(ended, [true; 2]);
        assert!(read.iter().all(|read| read == &body));
        assert!(world.wire.borrow().refused_sends > 20);
    }
}

fn turn(world: &mut World) -> [usize; 2] {
    world.wire.borrow_mut().sends.clear();
    world.poll_driver();
    let wire = world.wire.borrow();
    assert!(wire.sends.iter().all(|&(_, n)| n <= 44));
    [0, 1].map(|i| wire.sends.iter().filter(|(to, _)| world.clients.get(i).is_some_and(|c| c.addr == *to)).map(|(_, n)| n).sum())
}

fn clients(world: &mut World) {
    for client in &mut world.clients {
        client.drive(world.time.now.get(), &world.wire);
    }
}

#[test]
fn a_connection_sends_no_more_than_its_share_in_a_turn() {
    for (segments, limit) in [(1, 20), (2, 44), (10, 44), (44, 44), (64, 44)] {
        for full in [false, true] {
            let (_endpoint, connections, mut world) = connected_to(1, |_| {});
            world.wire.borrow_mut().segments = segments;
            let mut send = answer_to(&connections[0], &mut world, 0);
            let id = send.id();
            let body = pattern(1 << 20);
            let data = body.clone();
            let mut task = Task::new(async move { send.write_all(&data).await.unwrap() });
            let mut read = Vec::new();
            let mut most = 0;
            let mut ended = false;
            for round in 0..10_000 {
                task.run();
                if full {
                    let writer = {
                        let mut wire = world.wire.borrow_mut();
                        wire.room = Some(round * 7 % 50);
                        wire.writer.take()
                    };
                    writer.into_iter().for_each(Waker::wake);
                }
                if world.woken() {
                    let [sent, _] = turn(&mut world);
                    assert!(sent <= limit, "{sent} datagrams in a turn, {segments} in a send");
                    most = most.max(sent);
                    if round % 3 > 0 {
                        continue;
                    }
                }
                clients(&mut world);
                if world.clients[0].read(id, &mut read).is_some() {
                    ended = true;
                    break;
                }
                if !world.woken() && world.wire.borrow().writer.is_none() {
                    world.advance(Duration::from_millis(5));
                }
            }
            assert!(ended);
            assert!(read == body);
            assert_eq!(most, limit);
        }
    }
}

#[test]
fn a_short_answer_is_not_held_up_by_a_large_one_on_another_connection() {
    for segments in [1, 10, 44] {
        let limit = if segments == 1 { 20 } else { 44 };
        let (_endpoint, connections, mut world) = connected_to(2, |_| {});
        world.wire.borrow_mut().segments = segments;
        let mut large = answer_to(&connections[0], &mut world, 0);
        let mut short = answer_to(&connections[1], &mut world, 1);
        let id = short.id();
        let mut task = Task::new(async move { large.write_chunk(Bytes::from(pattern(1 << 20))).await.unwrap() });
        task.run();
        let busy = (0..1000).any(|_| {
            let full_share = turn(&mut world)[0] == limit;
            let again = world.woken();
            clients(&mut world);
            full_share && again
        });
        assert!(busy);
        ready(short.write_all(b"short")).unwrap();
        short.finish().unwrap();
        let sent = turn(&mut world);
        assert!(sent[0] > 0 && sent[1] > 0, "{sent:?}");
        clients(&mut world);
        let mut read = Vec::new();
        assert_eq!(world.clients[1].read(id, &mut read), Some(Ok(())));
        assert_eq!(read, b"short");
    }
}

#[test]
fn a_socket_with_room_for_one_send_is_shared_by_the_connections() {
    let (_endpoint, connections, mut world) = connected_to(2, |_| {});
    let mut tasks = Vec::new();
    for (i, connection) in connections.iter().enumerate() {
        let mut send = answer_to(connection, &mut world, i);
        tasks.push(Task::new(async move { send.write_chunk(Bytes::from(pattern(1 << 20))).await.unwrap() }));
    }
    world.wire.borrow_mut().segments = 2;
    world.wire.borrow_mut().room = Some(0);
    tasks.iter_mut().for_each(Task::run);
    let mut sent = [0; 2];
    for _ in 0..4 {
        world.wire.borrow_mut().room = Some(1);
        let now = turn(&mut world);
        sent = [sent[0] + now[0], sent[1] + now[1]];
    }
    assert!(sent[0] >= 2 && sent[1] >= 2, "{sent:?}");
}

#[test]
fn finishing_and_dropping_end_the_stream_at_the_client() {
    for dropped in [false, true] {
        let (_endpoint, connection, mut world) = connected(server_config());
        let mut send = answer_to(&connection, &mut world, 0);
        let id = send.id();
        ready(send.write_all(b"body")).unwrap();
        world.settle();
        let mut read = Vec::new();
        assert_eq!(world.clients[0].read(id, &mut read), None);
        let mut stopped = Box::pin(send.stopped());
        let mut also_stopped = Box::pin(send.stopped());
        let wakes = [waiting(stopped.as_mut()), waiting(also_stopped.as_mut())];
        let kept = if dropped {
            drop(send);
            None
        } else {
            send.finish().unwrap();
            assert!(send.finish().is_err());
            assert_eq!(ready(send.write_all(b"more")), Err(WriteError::ClosedStream));
            Some(send)
        };
        assert!(poll(stopped.as_mut()).is_pending());
        world.settle();
        assert_eq!(world.clients[0].read(id, &mut read), Some(Ok(())));
        assert_eq!(read, b"body");
        world.advance(Duration::from_millis(100));
        assert!(wakes.iter().all(|w| count(w) == 1));
        assert_eq!(ready(stopped), Ok(None));
        assert_eq!(ready(also_stopped), Ok(None));
        drop(kept);
        world.settle();
        assert!(world.clients[0].lost.is_none());
    }
}

#[test]
fn a_reset_reaches_the_client_with_its_code() {
    let (_endpoint, connection, mut world) = connected(server_config());
    let mut send = answer_to(&connection, &mut world, 0);
    let id = send.id();
    ready(send.write_all(b"part")).unwrap();
    world.settle();
    let mut stopped = Box::pin(send.stopped());
    let wakes = waiting(stopped.as_mut());
    send.reset(VarInt::from_u32(11)).unwrap();
    assert!(send.reset(VarInt::from_u32(12)).is_err());
    assert_eq!(ready(send.write_all(b"more")), Err(WriteError::ClosedStream));
    drop(send);
    world.settle();
    assert_eq!(world.clients[0].read(id, &mut Vec::new()), Some(Err(11)));
    world.advance(Duration::from_millis(100));
    assert_eq!(count(&wakes), 1);
    assert_eq!(ready(stopped), Ok(None));
}

#[test]
fn a_stop_by_the_client_wakes_a_blocked_writer_and_stopped_with_its_code() {
    let (_endpoint, connections, mut world) = connected_to(1, |transport| {
        transport.stream_receive_window(VarInt::from_u32(1000));
    });
    let mut send = answer_to(&connections[0], &mut world, 0);
    let id = send.id();
    let mut stopped = Box::pin(send.stopped());
    let body = pattern(5000);
    let mut write = Box::pin(send.write_all(&body));
    let wakes = [waiting(write.as_mut()), waiting(stopped.as_mut())];
    world.settle();
    world.advance(Duration::from_secs(5));
    assert!(wakes.iter().all(|w| count(w) == 0));
    world.clients[0].quic.recv_stream(id).stop(VarInt::from_u32(13)).unwrap();
    world.settle();
    assert!(wakes.iter().all(|w| count(w) == 1));
    assert_eq!(ready(write), Err(WriteError::Stopped(VarInt::from_u32(13))));
    assert_eq!(ready(stopped), Ok(Some(VarInt::from_u32(13))));
    assert!(send.finish().is_ok());
    drop(send);
    world.settle();
    assert!(world.clients[0].lost.is_none());
}

#[test]
fn a_lost_connection_wakes_what_waits_to_write_with_the_error() {
    for by_driver in [false, true] {
        let (_endpoint, connections, mut world) = connected_to(1, |transport| {
            transport.stream_receive_window(VarInt::from_u32(1000)).max_concurrent_uni_streams(VarInt::from_u32(0));
        });
        let mut send = answer_to(&connections[0], &mut world, 0);
        let mut stopped = Box::pin(send.stopped());
        let mut open = Box::pin(connections[0].open_uni());
        let body = pattern(5000);
        let mut write = Box::pin(send.write_all(&body));
        let wakes = [waiting(write.as_mut()), waiting(stopped.as_mut()), waiting(open.as_mut())];
        if by_driver {
            drop(world);
        } else {
            let now = world.time.now.get();
            world.clients[0].quic.close(now, VarInt::from_u32(3), Bytes::from_static(b"gone"));
            world.settle();
        }
        assert!(wakes.iter().all(|w| count(w) == 1));
        let error = connections[0].close_reason().unwrap();
        assert_eq!(ready(write), Err(WriteError::ConnectionLost(error.clone())));
        assert_eq!(ready(stopped), Err(StoppedError::ConnectionLost(error.clone())));
        assert_eq!(ready(open).err(), Some(error));
    }
}

#[test]
fn a_stream_opened_by_the_server_reaches_the_client_when_it_allows_one() {
    let (_endpoint, connections, mut world) = connected_to(1, |transport| {
        transport.max_concurrent_uni_streams(VarInt::from_u32(1));
    });
    let mut control = ready(connections[0].open_uni()).unwrap();
    let mut open = Box::pin(connections[0].open_uni());
    let opening = waiting(open.as_mut());
    ready(control.write_all(b"settings")).unwrap();
    world.settle();
    let id = world.clients[0].quic.streams().accept(Dir::Uni).unwrap();
    assert_eq!(id, control.id());
    let mut read = Vec::new();
    assert_eq!(world.clients[0].read(id, &mut read), None);
    assert_eq!(read, b"settings");
    assert_eq!(count(&opening), 0);
    drop(control);
    world.settle();
    assert_eq!(world.clients[0].read(id, &mut read), Some(Ok(())));
    world.settle();
    assert_eq!(count(&opening), 1);
    assert_ne!(ready(open).unwrap().id(), id);
}
