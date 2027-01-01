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

use bytes::BytesMut;
use quic_drive::{Clock, ConnectionError, Driver, Endpoint, EndpointConfig, Incoming, RecvMeta, ServerConfig, Socket, Transmit, VarInt, serve};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{ClientConfig, ConnectionHandle, DatagramEvent, Event, TransportConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const IDLE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Wire {
    to_server: VecDeque<(SocketAddr, Vec<u8>)>,
    to_clients: Vec<(SocketAddr, Vec<u8>)>,
    room: Option<usize>,
    refused_sends: usize,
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
                wire.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Some(room) => *room -= 1,
            None => {}
        }
        for packet in batch.contents.chunks(batch.segment_size.unwrap_or(batch.contents.len())) {
            wire.to_clients.push((batch.destination, packet.to_vec()));
        }
        Poll::Ready(Ok(()))
    }

    fn segments(&self) -> usize {
        10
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
}

impl Client {
    fn new(port: u16, now: Instant) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert()).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut endpoint = quinn_proto::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, quic) = endpoint.connect(now, config, server_addr(), "localhost").unwrap();
        Client { addr: SocketAddr::new("192.0.2.2".parse().unwrap(), port), endpoint, handle, quic, connected: false, lost: None }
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
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("key.pem")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert()], key)
        .unwrap();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(IDLE.try_into().unwrap()));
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
        let wire = Rc::new(RefCell::new(Wire::default()));
        let time = Rc::new(Time { now: Cell::new(Instant::now()), until: Cell::new(None), waker: RefCell::new(None) });
        let (endpoint, driver) =
            serve(EndpointConfig::default(), config, TestSocket(wire.clone(), time.clone()), TestClock(time.clone()));
        let clients = (0..clients).map(|i| Client::new(1000 + i, time.now.get())).collect();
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
