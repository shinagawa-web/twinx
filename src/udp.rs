use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;

const BATCH: usize = 32;
const RECV_SIZE: usize = 65536;
const SEND_SIZE: usize = 1 << 20;
pub const MAX_RUN: usize = 65000;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Control([u8; 64]);

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn set(socket: &UdpSocket, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    let len = size_of::<libc::c_int>() as libc::socklen_t;
    check(unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&raw const value).cast(), len) }).map(drop)
}

pub fn prepare(socket: &UdpSocket) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    set(socket, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE)?;
    set(socket, libc::SOL_UDP, libc::UDP_GRO, 1)
}

pub struct Receiver {
    data: Vec<u8>,
    names: Vec<libc::sockaddr_in>,
    controls: Vec<Control>,
    iovs: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
}

impl Receiver {
    pub fn new() -> Self {
        let mut data = vec![0; BATCH * RECV_SIZE];
        let mut names = vec![unsafe { zeroed::<libc::sockaddr_in>() }; BATCH];
        let mut controls = vec![Control([0; 64]); BATCH];
        let mut iovs: Vec<_> = data
            .chunks_exact_mut(RECV_SIZE)
            .map(|c| libc::iovec { iov_base: c.as_mut_ptr().cast(), iov_len: RECV_SIZE })
            .collect();
        let mut headers = vec![unsafe { zeroed::<libc::mmsghdr>() }; BATCH];
        for (i, h) in headers.iter_mut().enumerate() {
            h.msg_hdr.msg_name = (&raw mut names[i]).cast();
            h.msg_hdr.msg_control = (&raw mut controls[i]).cast();
            h.msg_hdr.msg_iov = &raw mut iovs[i];
            h.msg_hdr.msg_iovlen = 1;
        }
        Receiver { data, names, controls, iovs, headers }
    }

    pub fn receive(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        for h in &mut self.headers {
            h.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as _;
            h.msg_hdr.msg_controllen = size_of::<Control>() as _;
        }
        debug_assert_eq!(self.iovs.len(), self.controls.len());
        let n = unsafe {
            libc::recvmmsg(socket.as_raw_fd(), self.headers.as_mut_ptr(), BATCH as _, libc::MSG_DONTWAIT, std::ptr::null_mut())
        };
        check(n).map(|n| n as usize)
    }

    pub fn full(n: usize) -> bool {
        n == BATCH
    }

    pub fn message(&self, i: usize) -> (SocketAddrV4, usize, &[u8]) {
        let len = self.headers[i].msg_len as usize;
        let mut segment = len;
        let header = &self.headers[i].msg_hdr;
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(header);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                    segment = libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned() as usize;
                }
                c = libc::CMSG_NXTHDR(header, c);
            }
        }
        let name = &self.names[i];
        let from = SocketAddrV4::new(Ipv4Addr::from(u32::from_be(name.sin_addr.s_addr)), u16::from_be(name.sin_port));
        (from, segment.max(1), &self.data[i * RECV_SIZE..][..len])
    }
}

struct Run {
    to: SocketAddrV4,
    data: Vec<u8>,
    segment: usize,
}

pub struct Sender {
    spare: Vec<Vec<u8>>,
    used: usize,
    runs: Vec<Run>,
    names: Vec<libc::sockaddr_in>,
    controls: Vec<Control>,
    iovs: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
}

impl Sender {
    pub fn new() -> Self {
        Sender {
            spare: Vec::new(),
            used: 0,
            runs: Vec::new(),
            names: Vec::new(),
            controls: Vec::new(),
            iovs: Vec::new(),
            headers: Vec::new(),
        }
    }

    pub fn buffer(&mut self, socket: &UdpSocket) -> Vec<u8> {
        if self.used + MAX_RUN > SEND_SIZE {
            self.flush(socket);
        }
        self.spare.pop().unwrap_or_else(|| Vec::with_capacity(4096))
    }

    pub fn give_back(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();
        self.spare.push(buffer);
    }

    pub fn push(&mut self, to: SocketAddrV4, data: Vec<u8>, segment: Option<usize>) {
        self.used += data.len();
        let segment = segment.unwrap_or(data.len());
        self.runs.push(Run { to, data, segment });
    }

    pub fn flush(&mut self, socket: &UdpSocket) {
        let n = self.runs.len();
        if n == 0 {
            return;
        }
        let zero = unsafe { zeroed::<libc::mmsghdr>() };
        self.names.resize(n, unsafe { zeroed() });
        self.controls.resize(n, Control([0; 64]));
        self.iovs.resize(n, libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 });
        self.headers.clear();
        self.headers.resize(n, zero);
        for (i, run) in self.runs.iter_mut().enumerate() {
            let name = &mut self.names[i];
            name.sin_family = libc::AF_INET as _;
            name.sin_port = run.to.port().to_be();
            name.sin_addr.s_addr = u32::from(*run.to.ip()).to_be();
            self.iovs[i] = libc::iovec { iov_base: run.data.as_mut_ptr().cast(), iov_len: run.data.len() };
            let h = &mut self.headers[i].msg_hdr;
            h.msg_name = (&raw mut *name).cast();
            h.msg_namelen = size_of::<libc::sockaddr_in>() as _;
            h.msg_iov = &raw mut self.iovs[i];
            h.msg_iovlen = 1;
            if run.data.len() > run.segment {
                h.msg_control = (&raw mut self.controls[i]).cast();
                unsafe {
                    h.msg_controllen = libc::CMSG_SPACE(2) as _;
                    let c = libc::CMSG_FIRSTHDR(h);
                    (*c).cmsg_level = libc::SOL_UDP;
                    (*c).cmsg_type = libc::UDP_SEGMENT;
                    (*c).cmsg_len = libc::CMSG_LEN(2) as _;
                    libc::CMSG_DATA(c).cast::<u16>().write_unaligned(run.segment as u16);
                }
            }
        }
        let mut at = 0;
        while at < n {
            let count = (n - at).min(1024);
            let sent = check(unsafe {
                libc::sendmmsg(socket.as_raw_fd(), self.headers[at..].as_mut_ptr(), count as _, libc::MSG_DONTWAIT)
            });
            match sent {
                Ok(sent) => at += sent as usize,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut wait = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    unsafe { libc::poll(&raw mut wait, 1, 10) };
                }
                Err(_) => at += 1,
            }
        }
        for run in std::mem::take(&mut self.runs) {
            self.give_back(run.data);
        }
        self.used = 0;
    }
}

pub fn wait(udp: &UdpSocket, tcp: &std::net::TcpListener, timeout: Option<std::time::Duration>) -> io::Result<(bool, bool)> {
    let timeout = timeout.map_or(-1, |t| t.as_nanos().div_ceil(1_000_000).min(60_000) as libc::c_int);
    let mut fds = [udp.as_raw_fd(), tcp.as_raw_fd()].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    match check(unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) }) {
        Err(e) if e.kind() != io::ErrorKind::Interrupted => Err(e),
        Err(_) => Ok((false, false)),
        Ok(_) => Ok((fds[0].revents != 0, fds[1].revents != 0)),
    }
}
