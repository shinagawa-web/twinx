use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::ops::Deref;
use std::rc::Rc;
use std::task::{Context, Waker};
use std::time::Instant;

use bytes::Bytes;
use quinn_proto::{ConnectionError, ConnectionHandle, Dir, Event, StreamEvent, StreamId, TransportError, TransportErrorCode, VarInt};

use crate::Clock;

#[derive(Default)]
pub(crate) struct Wakers(Vec<Waker>);

impl Wakers {
    pub(crate) fn register(&mut self, cx: &Context) {
        if !self.0.iter().any(|w| w.will_wake(cx.waker())) {
            self.0.push(cx.waker().clone());
        }
    }
}

#[derive(Default)]
pub(crate) struct StreamWakers(Vec<(StreamId, Waker)>);

impl StreamWakers {
    pub(crate) fn set(&mut self, id: StreamId, cx: &Context) {
        match self.0.iter_mut().find(|(at, _)| *at == id) {
            Some((_, waker)) => waker.clone_from(cx.waker()),
            None => self.0.push((id, cx.waker().clone())),
        }
    }

    pub(crate) fn add(&mut self, id: StreamId, cx: &Context) {
        if !self.0.iter().any(|(at, waker)| *at == id && waker.will_wake(cx.waker())) {
            self.0.push((id, cx.waker().clone()));
        }
    }

    pub(crate) fn remove(&mut self, id: StreamId) {
        if !self.0.is_empty() {
            self.0.retain(|(at, _)| *at != id);
        }
    }

    fn take(&mut self, id: StreamId, wakes: &mut Vec<Waker>) {
        if !self.0.is_empty() {
            wakes.extend(self.0.extract_if(.., |(at, _)| *at == id).map(|(_, waker)| waker));
        }
    }

    fn take_all(&mut self, wakes: &mut Vec<Waker>) {
        wakes.extend(self.0.drain(..).map(|(_, waker)| waker));
    }
}

pub(crate) struct Conn {
    pub(crate) quic: quinn_proto::Connection,
    pub(crate) handle: ConnectionHandle,
    pub(crate) queued: bool,
    pub(crate) armed: Option<Instant>,
    pub(crate) connected: bool,
    pub(crate) error: Option<ConnectionError>,
    pub(crate) connecting: Wakers,
    pub(crate) closed: Wakers,
    pub(crate) opened: [Wakers; 2],
    pub(crate) openable: Wakers,
    pub(crate) readers: StreamWakers,
    pub(crate) writers: StreamWakers,
    pub(crate) stopped: StreamWakers,
    pub(crate) sent: usize,
}

impl Conn {
    pub(crate) fn take_events(&mut self, wakes: &mut Vec<Waker>) {
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Connected => {
                    self.connected = true;
                    wakes.append(&mut self.connecting.0);
                }
                Event::ConnectionLost { reason } => self.fail(reason, wakes),
                Event::Stream(StreamEvent::Opened { dir }) => wakes.append(&mut self.opened[dir as usize].0),
                Event::Stream(StreamEvent::Available { dir: Dir::Uni }) => wakes.append(&mut self.openable.0),
                Event::Stream(StreamEvent::Readable { id }) => self.readers.take(id, wakes),
                Event::Stream(StreamEvent::Writable { id }) => self.writers.take(id, wakes),
                Event::Stream(StreamEvent::Finished { id }) => self.stopped.take(id, wakes),
                Event::Stream(StreamEvent::Stopped { id, .. }) => {
                    self.stopped.take(id, wakes);
                    self.writers.take(id, wakes);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn fail(&mut self, reason: ConnectionError, wakes: &mut Vec<Waker>) {
        self.error.get_or_insert(reason);
        wakes.append(&mut self.connecting.0);
        wakes.append(&mut self.closed.0);
        for opened in &mut self.opened {
            wakes.append(&mut opened.0);
        }
        wakes.append(&mut self.openable.0);
        self.readers.take_all(wakes);
        self.writers.take_all(wakes);
        self.stopped.take_all(wakes);
    }
}

pub(crate) struct Reply {
    pub(crate) transmit: quinn_proto::Transmit,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct State {
    pub(crate) quic: quinn_proto::Endpoint,
    pub(crate) clock: Rc<RefCell<dyn Clock>>,
    pub(crate) conns: Vec<Option<Rc<RefCell<Conn>>>>,
    pub(crate) open: usize,
    pub(crate) queue: VecDeque<usize>,
    pub(crate) charged: Vec<usize>,
    pub(crate) timers: BTreeSet<(Instant, usize)>,
    pub(crate) waiting: VecDeque<quinn_proto::Incoming>,
    pub(crate) accepting: Wakers,
    pub(crate) replies: Vec<Reply>,
    pub(crate) endpoints: usize,
    pub(crate) incomings: usize,
    pub(crate) driver: Option<Waker>,
    pub(crate) lost: bool,
    pub(crate) wakes: Vec<Waker>,
}

impl State {
    pub(crate) fn new(quic: quinn_proto::Endpoint, clock: Rc<RefCell<dyn Clock>>) -> Self {
        State {
            quic,
            clock,
            conns: Vec::new(),
            open: 0,
            queue: VecDeque::new(),
            charged: Vec::new(),
            timers: BTreeSet::new(),
            waiting: VecDeque::new(),
            accepting: Wakers::default(),
            replies: Vec::new(),
            endpoints: 0,
            incomings: 0,
            driver: None,
            lost: false,
            wakes: Vec::new(),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        self.clock.borrow().now()
    }

    pub(crate) fn insert(&mut self, handle: ConnectionHandle, quic: quinn_proto::Connection) -> Rc<RefCell<Conn>> {
        let conn = Rc::new(RefCell::new(Conn {
            quic,
            handle,
            queued: false,
            armed: None,
            connected: false,
            error: None,
            connecting: Wakers::default(),
            closed: Wakers::default(),
            opened: Default::default(),
            openable: Wakers::default(),
            readers: StreamWakers::default(),
            writers: StreamWakers::default(),
            stopped: StreamWakers::default(),
            sent: 0,
        }));
        if self.conns.len() <= handle.0 {
            self.conns.resize_with(handle.0 + 1, || None);
        }
        self.conns[handle.0] = Some(conn.clone());
        self.open += 1;
        self.enqueue(&mut conn.borrow_mut());
        conn
    }

    pub(crate) fn remove(&mut self, conn: &mut Conn) {
        if let Some(at) = conn.armed.take() {
            self.timers.remove(&(at, conn.handle.0));
        }
        self.conns[conn.handle.0] = None;
        self.open -= 1;
    }

    pub(crate) fn enqueue(&mut self, conn: &mut Conn) {
        if !conn.queued {
            conn.queued = true;
            self.queue.push_back(conn.handle.0);
        }
    }

    pub(crate) fn transmit(&mut self, conn: &mut Conn) {
        if conn.error.is_none() {
            self.enqueue(conn);
            self.wake_driver();
        }
    }

    pub(crate) fn arm(&mut self, conn: &mut Conn) {
        let Some(at) = conn.quic.poll_timeout() else { return };
        if conn.armed.is_some_and(|armed| armed <= at) {
            return;
        }
        if let Some(old) = conn.armed.replace(at) {
            self.timers.remove(&(old, conn.handle.0));
        }
        self.timers.insert((at, conn.handle.0));
    }

    pub(crate) fn refuse(&mut self, incoming: quinn_proto::Incoming) {
        let mut data = Vec::new();
        let transmit = self.quic.refuse(incoming, &mut data);
        self.replies.push(Reply { transmit, data });
    }

    pub(crate) fn announce(&mut self, incoming: quinn_proto::Incoming) {
        if self.endpoints == 0 {
            self.refuse(incoming);
        } else {
            self.waiting.push_back(incoming);
            self.wakes.append(&mut self.accepting.0);
        }
    }

    pub(crate) fn wake_driver(&mut self) {
        self.wakes.extend(self.driver.take());
    }

    pub(crate) fn lose(&mut self) {
        if std::mem::replace(&mut self.lost, true) {
            return;
        }
        for incoming in self.waiting.drain(..) {
            self.quic.ignore(incoming);
        }
        for conn in self.conns.drain(..).flatten() {
            conn.borrow_mut().fail(driver_lost(), &mut self.wakes);
        }
        self.open = 0;
        self.queue.clear();
        self.timers.clear();
        self.replies.clear();
        self.wakes.append(&mut self.accepting.0);
    }
}

pub(crate) fn driver_lost() -> ConnectionError {
    ConnectionError::TransportError(TransportError {
        code: TransportErrorCode::INTERNAL_ERROR,
        frame: None,
        reason: "the driver is gone".to_string(),
    })
}

#[derive(Clone)]
pub(crate) struct Shared(pub(crate) Rc<RefCell<State>>);

impl Shared {
    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let (result, mut wakes) = {
            let mut state = self.0.borrow_mut();
            let result = f(&mut state);
            if state.wakes.is_empty() {
                return result;
            }
            (result, std::mem::take(&mut state.wakes))
        };
        for waker in wakes.drain(..) {
            waker.wake();
        }
        let mut state = self.0.borrow_mut();
        if state.wakes.capacity() == 0 {
            state.wakes = wakes;
        }
        result
    }
}

pub(crate) struct Handles {
    pub(crate) shared: Shared,
    pub(crate) conn: Rc<RefCell<Conn>>,
}

impl Handles {
    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut State, &mut Conn) -> T) -> T {
        self.shared.with(|state| f(state, &mut self.conn.borrow_mut()))
    }

    pub(crate) fn close(&self, code: VarInt, reason: Bytes) {
        self.with(|state, conn| {
            if conn.error.is_some() {
                return;
            }
            conn.quic.close(state.now(), code, reason);
            conn.fail(ConnectionError::LocallyClosed, &mut state.wakes);
            state.enqueue(conn);
            state.wake_driver();
        });
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        self.close(VarInt::from_u32(0), Bytes::new());
    }
}

#[derive(Clone)]
pub(crate) struct ConnRef(Rc<Handles>);

impl ConnRef {
    pub(crate) fn new(shared: Shared, conn: Rc<RefCell<Conn>>) -> Self {
        ConnRef(Rc::new(Handles { shared, conn }))
    }
}

impl Deref for ConnRef {
    type Target = Handles;

    fn deref(&self) -> &Handles {
        &self.0
    }
}
