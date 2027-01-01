use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::{DatagramEvent, EndpointConfig, ServerConfig};
use quinn_udp::{BATCH_SIZE, RecvMeta};

use crate::endpoint::Endpoint;
use crate::limiter::WorkLimiter;
use crate::shared::{Conn, Reply, Shared, State};
use crate::{Clock, Socket};

const RECV_TIME_BOUND: Duration = Duration::from_micros(50);
const RECV_SIZE: usize = 64 << 10;
const MAX_SEGMENTS: usize = 44;
const MAX_DATAGRAMS_WITHOUT_GSO: usize = 20;

pub fn serve<S: Socket, C: Clock + 'static>(
    ends: EndpointConfig,
    server: ServerConfig,
    socket: S,
    clock: C,
) -> (Endpoint, Driver<S, C>) {
    let clock = Rc::new(RefCell::new(clock));
    let quic = quinn_proto::Endpoint::new(Arc::new(ends), Some(Arc::new(server)), true, None);
    let shared = Shared(Rc::new(RefCell::new(State::new(quic, clock.clone()))));
    let driver = Driver {
        shared: shared.clone(),
        clock,
        receiver: Receiver { data: vec![0; BATCH_SIZE * RECV_SIZE], limiter: WorkLimiter::new(RECV_TIME_BOUND) },
        sender: Sender { socket, kept: None, data: Vec::new() },
    };
    (Endpoint::new(shared), driver)
}

pub struct Driver<S: Socket, C: Clock> {
    shared: Shared,
    clock: Rc<RefCell<C>>,
    receiver: Receiver,
    sender: Sender<S>,
}

impl<S: Socket, C: Clock> Unpin for Driver<S, C> {}

impl<S: Socket, C: Clock> Future for Driver<S, C> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let Driver { shared, clock, receiver, sender } = self.get_mut();
        shared.with(|state| {
            if state.lost {
                return Poll::Ready(Ok(()));
            }
            let result = turn(state, clock, receiver, sender, cx);
            if result.is_ready() {
                state.lose();
            }
            result
        })
    }
}

impl<S: Socket, C: Clock> Drop for Driver<S, C> {
    fn drop(&mut self) {
        self.shared.with(State::lose);
    }
}

fn turn<S: Socket, C: Clock>(
    state: &mut State,
    clock: &RefCell<C>,
    receiver: &mut Receiver,
    sender: &mut Sender<S>,
    cx: &mut Context,
) -> Poll<io::Result<()>> {
    let now = clock.borrow().now();
    let more = match receiver.receive(state, &mut sender.socket, clock, now, cx) {
        Ok(more) => more,
        Err(e) => return Poll::Ready(Err(e)),
    };
    expire(state, now);
    if let Some((slot, datagrams)) = sender.flush(cx)
        && let Some(conn) = state.conns.get(slot).and_then(Option::as_ref)
    {
        conn.borrow_mut().sent = datagrams;
        state.charged.push(slot);
    }
    drive(state, sender, now, cx);
    for reply in std::mem::take(&mut state.replies) {
        answer(&mut sender.socket, &reply.transmit, &reply.data, cx);
    }
    if state.endpoints == 0 && state.incomings == 0 && state.open == 0 && sender.kept.is_none() {
        return Poll::Ready(Ok(()));
    }
    let next = state.timers.first().map(|&(at, _)| at);
    let due = clock.borrow_mut().poll_until(next, cx).is_ready() && next.is_some();
    state.driver = Some(cx.waker().clone());
    let unsent = !state.queue.is_empty() && sender.kept.is_none();
    if more || due || unsent {
        cx.waker().wake_by_ref();
    }
    Poll::Pending
}

fn expire(state: &mut State, now: Instant) {
    while let Some(&(at, slot)) = state.timers.first() {
        if at > now {
            break;
        }
        state.timers.pop_first();
        let Some(conn) = state.conns[slot].clone() else { continue };
        let conn = &mut *conn.borrow_mut();
        conn.armed = None;
        if conn.quic.poll_timeout().is_some_and(|at| at <= now) {
            conn.quic.handle_timeout(now);
            state.enqueue(conn);
        } else {
            state.arm(conn);
        }
    }
}

fn drive<S: Socket>(state: &mut State, sender: &mut Sender<S>, now: Instant, cx: &mut Context) {
    let mut skipped = VecDeque::new();
    let mut unsent = VecDeque::new();
    while let Some(slot) = state.queue.pop_front() {
        let Some(conn) = state.conns[slot].clone() else { continue };
        let conn = &mut *conn.borrow_mut();
        conn.queued = false;
        let mut drained = exchange(state, conn);
        conn.take_events(&mut state.wakes);
        let full = sender.kept.is_some();
        if conn.sent == 0 {
            state.charged.push(slot);
        }
        let all_sent = sender.send(conn, now, cx);
        drained |= exchange(state, conn);
        if drained {
            conn.take_events(&mut state.wakes);
            state.remove(conn);
            continue;
        }
        state.arm(conn);
        if !all_sent && !conn.queued {
            conn.queued = true;
            if full { &mut skipped } else { &mut unsent }.push_back(slot);
        }
    }
    state.queue.append(&mut skipped);
    state.queue.append(&mut unsent);
    for slot in state.charged.drain(..) {
        if let Some(conn) = &state.conns[slot] {
            conn.borrow_mut().sent = 0;
        }
    }
}

fn exchange(state: &mut State, conn: &mut Conn) -> bool {
    let mut drained = false;
    while let Some(event) = conn.quic.poll_endpoint_events() {
        drained |= event.is_drained();
        if let Some(event) = state.quic.handle_event(conn.handle, event) {
            conn.quic.handle_event(event);
            state.enqueue(conn);
        }
    }
    drained
}

struct Receiver {
    data: Vec<u8>,
    limiter: WorkLimiter,
}

impl Receiver {
    fn receive<S: Socket, C: Clock>(
        &mut self,
        state: &mut State,
        socket: &mut S,
        clock: &RefCell<C>,
        now: Instant,
        cx: &mut Context,
    ) -> io::Result<bool> {
        let time = || clock.borrow().now();
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut chunks = self.data.chunks_exact_mut(RECV_SIZE);
        let mut bufs: [IoSliceMut; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().expect("a buffer for each message")));
        self.limiter.start(|| now);
        let result = loop {
            match socket.poll_recv(cx, &mut bufs, &mut metas) {
                Poll::Pending => break Ok(false),
                Poll::Ready(Ok(n)) => {
                    self.limiter.record(n.max(1));
                    for (meta, buf) in metas.iter().zip(&bufs).take(n) {
                        let mut data = BytesMut::from(&buf[..meta.len]);
                        while !data.is_empty() {
                            let packet = data.split_to(meta.stride.clamp(1, data.len()));
                            handle(state, socket, now, meta, packet, cx);
                        }
                    }
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => self.limiter.record(1),
                Poll::Ready(Err(e)) => break Err(e),
            }
            if !self.limiter.allows(time) {
                break Ok(true);
            }
        };
        self.limiter.finish(time);
        result
    }
}

fn handle<S: Socket>(state: &mut State, socket: &mut S, now: Instant, meta: &RecvMeta, packet: BytesMut, cx: &mut Context) {
    let ecn = meta.ecn.and_then(|e| quinn_proto::EcnCodepoint::from_bits(e as u8));
    let mut data = Vec::new();
    match state.quic.handle(now, meta.addr, meta.dst_ip, ecn, packet, &mut data) {
        Some(DatagramEvent::ConnectionEvent(handle, event)) => {
            if let Some(conn) = state.conns.get(handle.0).cloned().flatten() {
                let conn = &mut *conn.borrow_mut();
                conn.quic.handle_event(event);
                state.enqueue(conn);
            }
        }
        Some(DatagramEvent::NewConnection(incoming)) => {
            state.announce(incoming);
            for Reply { transmit, data } in state.replies.drain(..) {
                answer(socket, &transmit, &data, cx);
            }
        }
        Some(DatagramEvent::Response(transmit)) => answer(socket, &transmit, &data, cx),
        None => {}
    }
}

fn answer<S: Socket>(socket: &mut S, transmit: &quinn_proto::Transmit, data: &[u8], cx: &mut Context) {
    let _ = socket.poll_send(cx, &batch(transmit, data));
}

fn batch<'a>(transmit: &quinn_proto::Transmit, data: &'a [u8]) -> quinn_udp::Transmit<'a> {
    quinn_udp::Transmit {
        destination: transmit.destination,
        ecn: transmit.ecn.and_then(|e| quinn_udp::EcnCodepoint::from_bits(e as u8)),
        contents: &data[..transmit.size],
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    }
}

struct Kept {
    transmit: quinn_proto::Transmit,
    slot: usize,
}

struct Sender<S> {
    socket: S,
    kept: Option<Kept>,
    data: Vec<u8>,
}

impl<S: Socket> Sender<S> {
    fn flush(&mut self, cx: &mut Context) -> Option<(usize, usize)> {
        let Kept { transmit, slot } = self.kept.as_ref()?;
        if self.socket.poll_send(cx, &batch(transmit, &self.data)).is_pending() {
            return None;
        }
        let sent = (*slot, transmit.segment_size.map_or(1, |size| transmit.size.div_ceil(size)));
        self.kept = None;
        Some(sent)
    }

    fn send(&mut self, conn: &mut Conn, now: Instant, cx: &mut Context) -> bool {
        let segments = self.socket.segments().clamp(1, MAX_SEGMENTS);
        let limit = if segments == 1 { MAX_DATAGRAMS_WITHOUT_GSO } else { MAX_SEGMENTS };
        while self.kept.is_none() && conn.sent < limit {
            self.data.clear();
            let Some(transmit) = conn.quic.poll_transmit(now, segments.min(limit - conn.sent), &mut self.data) else {
                return true;
            };
            self.kept = Some(Kept { transmit, slot: conn.handle.0 });
            if let Some((_, datagrams)) = self.flush(cx) {
                conn.sent += datagrams;
            }
        }
        false
    }
}
