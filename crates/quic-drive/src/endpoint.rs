use std::future::poll_fn;
use std::net::SocketAddr;
use std::task::Poll;

use quinn_proto::ConnectionError;

use crate::connection::Connecting;
use crate::shared::{ConnRef, Reply, Shared, driver_lost};

pub struct Endpoint(Shared);

impl Endpoint {
    pub(crate) fn new(shared: Shared) -> Self {
        shared.with(|state| state.endpoints += 1);
        Endpoint(shared)
    }

    pub async fn accept(&self) -> Option<Incoming> {
        poll_fn(|cx| {
            self.0.with(|state| {
                if state.lost {
                    return Poll::Ready(None);
                }
                let Some(incoming) = state.waiting.pop_front() else {
                    state.accepting.register(cx);
                    return Poll::Pending;
                };
                state.incomings += 1;
                Poll::Ready(Some(Incoming { quic: Some(incoming), shared: self.0.clone() }))
            })
        })
        .await
    }
}

impl Clone for Endpoint {
    fn clone(&self) -> Self {
        Endpoint::new(self.0.clone())
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.0.with(|state| {
            state.endpoints -= 1;
            if state.endpoints == 0 {
                while let Some(incoming) = state.waiting.pop_front() {
                    state.refuse(incoming);
                }
                state.wake_driver();
            }
        });
    }
}

pub struct Incoming {
    quic: Option<quinn_proto::Incoming>,
    shared: Shared,
}

impl Incoming {
    pub fn accept(mut self) -> Result<Connecting, ConnectionError> {
        let incoming = self.quic.take().expect("an Incoming is answered once");
        let shared = self.shared.clone();
        let conn = shared.with(|state| {
            if state.lost {
                state.quic.ignore(incoming);
                return Err(driver_lost());
            }
            let now = state.now();
            let mut data = Vec::new();
            state.wake_driver();
            match state.quic.accept(incoming, now, &mut data, None) {
                Ok((handle, quic)) => Ok(state.insert(handle, quic)),
                Err(error) => {
                    state.replies.extend(error.response.map(|transmit| Reply { transmit, data }));
                    Err(error.cause)
                }
            }
        })?;
        Ok(Connecting(ConnRef::new(shared, conn)))
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.quic.as_ref().expect("an Incoming is answered once").remote_address()
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let incoming = self.quic.take();
        self.shared.with(|state| {
            state.incomings -= 1;
            match incoming {
                Some(incoming) if state.lost => state.quic.ignore(incoming),
                Some(incoming) => state.refuse(incoming),
                None => {}
            }
            state.wake_driver();
        });
    }
}
