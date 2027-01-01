use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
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
    pub(crate) readers: HashMap<StreamId, Waker>,
    pub(crate) writers: HashMap<StreamId, Waker>,
    pub(crate) stopped: HashMap<StreamId, Wakers>,
    pub(crate) sent: usize,
    handles: usize,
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
                Event::Stream(StreamEvent::Readable { id }) => wakes.extend(self.readers.remove(&id)),
                Event::Stream(StreamEvent::Writable { id }) => wakes.extend(self.writers.remove(&id)),
                Event::Stream(StreamEvent::Finished { id }) => wakes.extend(self.stopped.remove(&id).unwrap_or_default().0),
                Event::Stream(StreamEvent::Stopped { id, .. }) => {
                    wakes.extend(self.stopped.remove(&id).unwrap_or_default().0);
                    wakes.extend(self.writers.remove(&id));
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
        wakes.extend(self.readers.drain().map(|(_, waker)| waker));
        wakes.extend(self.writers.drain().map(|(_, waker)| waker));
        wakes.extend(self.stopped.drain().flat_map(|(_, wakers)| wakers.0));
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
            readers: HashMap::new(),
            writers: HashMap::new(),
            stopped: HashMap::new(),
            sent: 0,
            handles: 0,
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
        let (result, wakes) = {
            let mut state = self.0.borrow_mut();
            let result = f(&mut state);
            (result, std::mem::take(&mut state.wakes))
        };
        for waker in wakes {
            waker.wake();
        }
        result
    }
}

pub(crate) struct ConnRef {
    pub(crate) shared: Shared,
    pub(crate) conn: Rc<RefCell<Conn>>,
}

impl ConnRef {
    pub(crate) fn new(shared: Shared, conn: Rc<RefCell<Conn>>) -> Self {
        conn.borrow_mut().handles += 1;
        ConnRef { shared, conn }
    }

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

impl Clone for ConnRef {
    fn clone(&self) -> Self {
        ConnRef::new(self.shared.clone(), self.conn.clone())
    }
}

impl Drop for ConnRef {
    fn drop(&mut self) {
        let last = {
            let mut conn = self.conn.borrow_mut();
            conn.handles -= 1;
            conn.handles == 0
        };
        if last {
            self.close(VarInt::from_u32(0), Bytes::new());
        }
    }
}
