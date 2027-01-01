use std::cell::RefCell;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, OwnedFd};
use std::task::{Context, Poll};

use rustix::io::Errno;
use rustix::pipe::{PipeFlags, SpliceFlags};
use tokio::io::Interest;
use tokio::net::TcpStream;

pub const PIPE_SIZE: usize = 256 * 1024;
pub const TURN: usize = 1024 * 1024;
const PIPE_LEAST: usize = 64 * 1024;
const PAGE: usize = 4096;
const KEPT: usize = 8;
const STALLED_BUFFER: usize = 256 * 1024;

thread_local! { static EMPTY: RefCell<Vec<Conduit>> = const { RefCell::new(Vec::new()) } }

#[cfg(test)]
thread_local! { pub static SPLICED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) } }

#[cfg(test)]
thread_local! { pub static BARRED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) } }

#[cfg(test)]
thread_local! { pub static LIMITED: std::cell::Cell<(usize, std::os::fd::RawFd)> = const { std::cell::Cell::new((0, -1)) } }

#[cfg(test)]
thread_local! { pub static STUCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) } }

pub fn limit(of: &TcpStream) {
    let _ = socket2::SockRef::from(of).set_recv_buffer_size(STALLED_BUFFER);
    #[cfg(test)]
    LIMITED.set((LIMITED.get().0 + 1, of.as_raw_fd()));
}

pub fn unlimit(of: &TcpStream) -> bool {
    #[cfg(test)]
    if STUCK.get() { return false }
    let none: libc::c_int = 0;
    unsafe { libc::setsockopt(of.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BUF_LOCK, (&raw const none).cast(), size_of::<libc::c_int>() as libc::socklen_t) == 0 }
}

#[cfg(test)]
pub fn locked(fd: std::os::fd::RawFd) -> bool {
    let (mut lock, mut len) = (0 as libc::c_int, size_of::<libc::c_int>() as libc::socklen_t);
    assert_eq!(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_BUF_LOCK, (&raw mut lock).cast(), &raw mut len) }, 0);
    lock != 0
}

pub struct Conduit {
    pub out: OwnedFd,
    pub into: OwnedFd,
    pub held: usize,
}

pub struct Lease(Option<Conduit>);

impl Lease {
    pub fn take() -> Option<Lease> {
        EMPTY.with_borrow_mut(Vec::pop).or_else(Conduit::new).map(|conduit| Lease(Some(conduit)))
    }

    pub fn conduit(&mut self) -> Option<&mut Conduit> {
        self.0.as_mut()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(conduit) = self.0.take().filter(|conduit| conduit.held == 0) else { return };
        let _ = EMPTY.try_with(|empty| {
            let mut empty = empty.borrow_mut();
            if empty.len() < KEPT { empty.push(conduit); }
        });
    }
}

#[derive(Debug)]
pub enum Stop {
    Done,
    Turn,
    UpstreamWaits,
    ClientWaits,
    UpstreamEnded,
    PartHeld,
    UpstreamFailed(Error),
    ClientFailed(#[allow(dead_code)] Error),
    Impossible,
}

#[derive(Debug)]
pub struct Passed {
    pub read: u64,
    pub written: u64,
    pub stop: Stop,
}

pub fn again(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

impl Conduit {
    pub fn new() -> Option<Conduit> {
        let (out, into) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).ok()?;
        let _ = rustix::pipe::fcntl_setpipe_size(&into, PIPE_SIZE);
        Conduit::of(out, into)
    }

    fn of(out: OwnedFd, into: OwnedFd) -> Option<Conduit> {
        rustix::pipe::fcntl_getpipe_size(&into).is_ok_and(|size| size >= PIPE_LEAST).then_some(Conduit { out, into, held: 0 })
    }

    pub fn fill(&mut self, from: &TcpStream, most: usize) -> Result<usize, Errno> {
        let n = rustix::pipe::splice(from, None, &self.into, None, most, SpliceFlags::MOVE | SpliceFlags::NONBLOCK)?;
        self.held += n;
        Ok(n)
    }

    pub fn drain(&mut self, to: &TcpStream) -> std::io::Result<usize> {
        self.drain_part(to, self.held)
    }

    fn drain_part(&mut self, to: &TcpStream, most: usize) -> std::io::Result<usize> {
        let n = to.try_io(Interest::WRITABLE, || Ok(rustix::pipe::splice(&self.out, None, to, None, most, SpliceFlags::MOVE | SpliceFlags::NONBLOCK)?))?;
        self.held -= n;
        Ok(n)
    }

    pub fn poll_pass(&mut self, cx: &mut Context<'_>, from: &TcpStream, to: &TcpStream, due: u64, edge: impl Fn(u64) -> u64) -> Passed {
        let (mut read, mut written) = (0, 0);
        let stop = self.pass(cx, (from, to), due, (&mut read, &mut written), edge);
        #[cfg(test)]
        SPLICED.set(SPLICED.get() + written);
        Passed { read, written, stop }
    }

    fn pass(&mut self, cx: &mut Context<'_>, (from, to): (&TcpStream, &TcpStream), due: u64, (read, written): (&mut u64, &mut u64), edge: impl Fn(u64) -> u64) -> Stop {
        loop {
            let end = edge(*written + self.held as u64);
            while *written < end {
                match to.poll_write_ready(cx) {
                    Poll::Pending => return Stop::ClientWaits,
                    Poll::Ready(Err(e)) => return Stop::ClientFailed(e),
                    Poll::Ready(Ok(())) => {}
                }
                match self.drain_part(to, (end - *written) as usize) {
                    Ok(0) => return Stop::ClientFailed(ErrorKind::WriteZero.into()),
                    Ok(n) => *written += n as u64,
                    Err(e) if again(&e) => {}
                    Err(e) => return Stop::ClientFailed(e),
                }
            }
            if *read >= due { return Stop::Done }
            if *read >= TURN as u64 {
                cx.waker().wake_by_ref();
                return Stop::Turn;
            }
            let most = (due - *read).min(TURN as u64 - *read).min(PIPE_SIZE as u64) as usize;
            match from.poll_read_ready(cx) {
                Poll::Pending => return Stop::UpstreamWaits,
                Poll::Ready(Err(e)) => return Stop::UpstreamFailed(e),
                Poll::Ready(Ok(())) => {}
            }
            match self.fill(from, most) {
                Ok(0) | Err(Errno::AGAIN | Errno::INTR) if self.held > 0 => return Stop::PartHeld,
                Ok(0) | Err(Errno::AGAIN | Errno::INTR) => match self.copy(from, most) {
                    Ok(0) => return Stop::UpstreamEnded,
                    Ok(n) => *read += n as u64,
                    Err(e) if again(&e) => {}
                    Err(e) => return Stop::UpstreamFailed(e),
                },
                Ok(n) => *read += n as u64,
                Err(Errno::INVAL | Errno::NOSYS | Errno::PERM) => return Stop::Impossible,
                Err(e) => return Stop::UpstreamFailed(e.into()),
            }
        }
    }

    fn copy(&mut self, from: &TcpStream, most: usize) -> std::io::Result<usize> {
        let mut part = [0; PAGE];
        let n = from.try_read(&mut part[..most.min(PAGE)])?;
        let mut kept = 0;
        while kept < n {
            match rustix::io::write(&self.into, &part[kept..n]) {
                Ok(more) => kept += more,
                Err(Errno::INTR) => {}
                Err(e) => return Err(Error::other(e)),
            }
        }
        self.held += n;
        Ok(n)
    }

    pub fn take_out(&mut self) -> std::io::Result<Vec<u8>> {
        let (mut bytes, mut at) = (vec![0; self.held], 0);
        while at < bytes.len() {
            match rustix::io::read(&self.out, &mut bytes[at..]) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => at += n,
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.held = 0;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + (i >> 8) * 7 + (i >> 16)) as u8).collect()
    }

    async fn pass_all(conduit: &mut Conduit, from: &TcpStream, to: &TcpStream, due: u64) -> Passed {
        let (mut read, mut written) = (0, 0);
        let passing = std::future::poll_fn(|cx| {
            let passed = conduit.poll_pass(cx, from, to, due - read, |n| n);
            read += passed.read;
            written += passed.written;
            match passed.stop {
                Stop::Turn | Stop::UpstreamWaits | Stop::ClientWaits => Poll::Pending,
                stop => Poll::Ready(stop),
            }
        });
        let stop = tokio::time::timeout(Duration::from_secs(20), passing).await.unwrap();
        Passed { read, written, stop }
    }

    #[test]
    fn a_megabyte_arrives_byte_for_byte() {
        crate::stream::block_on(async {
            let ((mut up_end, up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let (whole, mut got) = (bytes(1_000_000), vec![0; 1_000_000]);
            let mut conduit = Conduit::new().unwrap();
            let (passed, sent, read) = tokio::join!(pass_all(&mut conduit, &up, &client, 1_000_000), up_end.write_all(&whole), client_end.read_exact(&mut got));
            sent.unwrap();
            read.unwrap();
            assert!(matches!(passed, Passed { read: 1_000_000, written: 1_000_000, stop: Stop::Done }), "{passed:?}");
            assert!(got == whole);
            assert_eq!(conduit.held, 0);
        });
    }

    #[test]
    fn a_limited_socket_is_locked_until_it_is_given_back_to_the_kernel() {
        crate::stream::block_on(async {
            let (_far, up) = tcp_pair().await;
            assert!(!locked(up.as_raw_fd()));
            limit(&up);
            assert!(locked(up.as_raw_fd()));
            assert!(unlimit(&up));
            assert!(!locked(up.as_raw_fd()));
        });
    }

    #[test]
    fn what_is_beyond_the_edge_stays_in_the_pipe() {
        crate::stream::block_on(async {
            let ((mut up_end, up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let whole = bytes(10_000);
            up_end.write_all(&whole).await.unwrap();
            let mut conduit = Conduit::new().unwrap();
            let (mut read, mut written) = (0, 0);
            let passing = std::future::poll_fn(|cx| {
                let passed = conduit.poll_pass(cx, &up, &client, 1_000_000, |n| n / 4096 * 4096);
                (read, written) = (read + passed.read, written + passed.written);
                if read == 10_000 { Poll::Ready(passed.stop) } else { Poll::Pending }
            });
            let stop = tokio::time::timeout(Duration::from_secs(5), passing).await.unwrap();
            assert!(matches!(stop, Stop::PartHeld | Stop::UpstreamWaits), "{stop:?}");
            assert_eq!((written, conduit.held), (8192, 10_000 - 8192));
            assert!(conduit.take_out().unwrap() == whole[8192..]);
            let mut got = vec![0; 8192];
            client_end.read_exact(&mut got).await.unwrap();
            assert!(got == whole[..8192]);
        });
    }

    #[test]
    fn a_turn_ends_at_its_limit_and_asks_to_be_woken() {
        struct Woken(std::sync::atomic::AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: std::sync::Arc<Self>) { self.0.store(true, std::sync::atomic::Ordering::Relaxed) }
        }
        const SIZE: usize = 64_000_000;
        crate::stream::block_on(async {
            let ((up_end, up), (client, client_end)) = (tcp_pair().await, tcp_pair().await);
            let [mut up_end, mut client_end] = [up_end, client_end].map(|s| { let s = s.into_std().unwrap(); s.set_nonblocking(false).unwrap(); s });
            let sending = std::thread::spawn(move || std::io::Write::write_all(&mut up_end, &vec![7; SIZE]).unwrap());
            let taking = std::thread::spawn(move || std::io::copy(&mut client_end, &mut std::io::sink()).unwrap());
            let (mut conduit, mut due, mut turns) = (Conduit::new().unwrap(), SIZE as u64, 0);
            while due > 0 {
                let passed = std::future::poll_fn(|cx| {
                    let woken = std::sync::Arc::new(Woken(false.into()));
                    let waker = std::task::Waker::from(woken.clone());
                    let passed = conduit.poll_pass(&mut Context::from_waker(&waker), &up, &client, due, |n| n);
                    if matches!(passed.stop, Stop::Turn) {
                        assert_eq!(passed.read, TURN as u64);
                        assert!(woken.0.load(std::sync::atomic::Ordering::Relaxed));
                        turns += 1;
                    }
                    cx.waker().wake_by_ref();
                    Poll::Ready(passed)
                }).await;
                assert!(passed.read <= TURN as u64);
                assert!(matches!(passed.stop, Stop::Turn | Stop::UpstreamWaits | Stop::ClientWaits | Stop::Done), "{passed:?}");
                due -= passed.read;
                tokio::task::yield_now().await;
            }
            pass_all(&mut conduit, &up, &client, 0).await;
            drop(client);
            sending.join().unwrap();
            assert_eq!(taking.join().unwrap(), SIZE as u64);
            assert!(turns > 0);
        });
    }

    #[test]
    fn nothing_beyond_the_bytes_due_is_read() {
        crate::stream::block_on(async {
            let ((mut up_end, mut up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let whole = bytes(100_000);
            up_end.write_all(&whole).await.unwrap();
            let mut conduit = Conduit::new().unwrap();
            let passed = pass_all(&mut conduit, &up, &client, 70_001).await;
            assert!(matches!(passed, Passed { read: 70_001, written: 70_001, stop: Stop::Done }), "{passed:?}");
            let (mut got, mut rest) = (vec![0; 70_001], vec![0; 29_999]);
            client_end.read_exact(&mut got).await.unwrap();
            up.read_exact(&mut rest).await.unwrap();
            assert!(got == whole[..70_001] && rest == whole[70_001..]);
        });
    }

    #[test]
    fn what_a_client_that_reads_nothing_leaves_in_the_pipe_comes_out_whole() {
        crate::stream::block_on(async {
            const SIZE: usize = 32_000_000;
            let ((mut up_end, mut up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let whole = bytes(SIZE);
            let feeding = crate::clock::spawn_local({
                let whole = whole.clone();
                async move { up_end.write_all(&whole).await.unwrap(); }
            });
            let (mut conduit, mut read, mut written) = (Conduit::new().unwrap(), 0, 0);
            let stalled = std::future::poll_fn(|cx| {
                let passed = conduit.poll_pass(cx, &up, &client, SIZE as u64 - read, |n| n);
                read += passed.read;
                written += passed.written;
                match passed.stop {
                    Stop::ClientWaits => Poll::Ready(()),
                    Stop::Turn | Stop::UpstreamWaits => Poll::Pending,
                    stop => panic!("{stop:?}"),
                }
            });
            tokio::time::timeout(Duration::from_secs(20), stalled).await.unwrap();
            assert!(conduit.held > 0);
            assert_eq!(read - written, conduit.held as u64);
            let (written, read) = (written as usize, read as usize);
            let held = conduit.take_out().unwrap();
            assert_eq!(conduit.held, 0);
            assert!(held == whole[written..read]);
            let (mut got, mut rest) = (vec![0; written], vec![0; SIZE - read]);
            client_end.read_exact(&mut got).await.unwrap();
            up.read_exact(&mut rest).await.unwrap();
            assert!(got == whole[..written] && rest == whole[read..]);
            feeding.await.unwrap();
        });
    }

    #[test]
    fn an_upstream_that_ends_early_or_resets_is_told_apart() {
        crate::stream::block_on(async {
            let ((mut up_end, up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let mut conduit = Conduit::new().unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let passed = conduit.poll_pass(&mut cx, &up, &client, 10, |n| n);
            assert!(matches!(passed, Passed { read: 0, written: 0, stop: Stop::UpstreamWaits }), "{passed:?}");
            up_end.write_all(b"early").await.unwrap();
            drop(up_end);
            let passed = pass_all(&mut conduit, &up, &client, 10).await;
            assert!(matches!(passed, Passed { read: 5, written: 5, stop: Stop::UpstreamEnded }), "{passed:?}");
            let mut got = [0; 5];
            client_end.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"early");

            let (up_end, up) = tcp_pair().await;
            socket2::SockRef::from(&up_end).set_linger(Some(Duration::ZERO)).unwrap();
            drop(up_end);
            let passed = pass_all(&mut conduit, &up, &client, 10).await;
            assert!(matches!(&passed, Passed { read: 0, written: 0, stop: Stop::UpstreamFailed(e) } if e.kind() == ErrorKind::ConnectionReset), "{passed:?}");
        });
    }

    #[test]
    fn a_client_that_resets_is_told() {
        crate::stream::block_on(async {
            let ((mut up_end, up), (client, client_end)) = (tcp_pair().await, tcp_pair().await);
            socket2::SockRef::from(&client_end).set_linger(Some(Duration::ZERO)).unwrap();
            drop(client_end);
            client.ready(Interest::ERROR).await.unwrap();
            up_end.write_all(b"lost").await.unwrap();
            let passed = pass_all(&mut Conduit::new().unwrap(), &up, &client, 10).await;
            assert!(matches!(passed, Passed { read: 4, written: 0, stop: Stop::ClientFailed(_) }), "{passed:?}");
        });
    }

    #[test]
    fn bytes_behind_urgent_data_pass_and_come_before_the_end() {
        crate::stream::block_on(async {
            let ((up_end, up), (client, mut client_end)) = (tcp_pair().await, tcp_pair().await);
            let sock = socket2::SockRef::from(&up_end);
            sock.send(b"one").unwrap();
            sock.send_out_of_band(b"!").unwrap();
            sock.send(b"two").unwrap();
            sock.shutdown(std::net::Shutdown::Write).unwrap();
            let passed = pass_all(&mut Conduit::new().unwrap(), &up, &client, 100).await;
            assert!(matches!(passed, Passed { read: 6, written: 6, stop: Stop::UpstreamEnded }), "{passed:?}");
            let mut got = [0; 6];
            client_end.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"onetwo");
        });
    }

    #[test]
    fn where_splice_is_not_possible_nothing_is_read() {
        crate::stream::block_on(async {
            let ((mut up_end, mut up), (client, _client_end), (other, _other_end)) = (tcp_pair().await, tcp_pair().await, tcp_pair().await);
            let (out, _) = rustix::pipe::pipe().unwrap();
            let mut conduit = Conduit { out, into: OwnedFd::from(other.into_std().unwrap()), held: 0 };
            up_end.write_all(b"still here").await.unwrap();
            let passed = pass_all(&mut conduit, &up, &client, 10).await;
            assert!(matches!(passed, Passed { read: 0, written: 0, stop: Stop::Impossible }), "{passed:?}");
            let mut got = [0; 10];
            up.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"still here");
        });
    }

    #[test]
    fn only_empty_pipes_are_kept_and_a_few_of_them() {
        let many: Vec<Lease> = (0..KEPT + 2).map(|_| Lease::take().unwrap()).collect();
        drop(many);
        assert_eq!(EMPTY.with_borrow(Vec::len), KEPT);
        let mut used = Lease::take().unwrap();
        used.conduit().unwrap().held = 1;
        drop(used);
        assert_eq!(EMPTY.with_borrow(Vec::len), KEPT - 1);
    }

    #[test]
    fn a_pipe_under_64_kb_is_not_used_and_is_closed() {
        let (out, into) = rustix::pipe::pipe().unwrap();
        let far = out.try_clone().unwrap();
        rustix::pipe::fcntl_setpipe_size(&into, 4096).unwrap();
        assert!(Conduit::of(out, into).is_none());
        assert_eq!(rustix::io::read(&far, &mut [0; 1]).unwrap(), 0);
        assert!(Conduit::new().is_some());
    }
}
