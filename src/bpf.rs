use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

static MASTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

static GROUPS: std::sync::Mutex<Vec<(SocketAddr, OwnedFd, OwnedFd)>> = std::sync::Mutex::new(Vec::new());

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Insn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn { code, regs: (dst & 0x0f) | (src << 4), off, imm }
}

impl Insn {
    fn src(&self) -> u8 {
        self.regs >> 4
    }

    fn dst(&self) -> u8 {
        self.regs & 0x0f
    }
}

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_SOCKHASH: u32 = 18;
const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;
const BPF_ANY: u64 = 0;
const BPF_PSEUDO_MAP_FD: u8 = 1;
const LICENSE: &[u8] = b"BSD\0";

pub(crate) const SOCKMAP: &str = "ngx_quic_sockmap";

pub(crate) const COUNTS: &str = "ngx_quic_worker_counts";

pub(crate) const RELOCS: &[(&str, usize)] = &[(SOCKMAP, 81), (COUNTS, 97), (COUNTS, 106), (SOCKMAP, 133), (SOCKMAP, 170)];

pub(crate) const PROGRAM: [Insn; 180] = [
    insn(0xbf, 6, 1, 0, 0),
    insn(0x79, 9, 6, 8, 0),
    insn(0x79, 8, 6, 0, 0),
    insn(0xbf, 1, 8, 0, 0),
    insn(0x7, 1, 0, 0, 8),
    insn(0x2d, 9, 1, 11, 0),
    insn(0xbf, 3, 10, 0, 0),
    insn(0x7, 3, 0, 0, -17),
    insn(0xbf, 1, 6, 0, 0),
    insn(0xb7, 2, 0, 0, 8),
    insn(0xb7, 4, 0, 0, 1),
    insn(0x85, 0, 0, 0, 26),
    insn(0xb7, 7, 0, 0, 0),
    insn(0x15, 0, 0, 1, 0),
    insn(0x5, 0, 0, 163, 0),
    insn(0x71, 1, 10, -17, 0),
    insn(0x5, 0, 0, 2, 0),
    insn(0x71, 1, 1, 0, 0),
    insn(0x73, 10, 1, -17, 0),
    insn(0xb7, 2, 0, 0, 9),
    insn(0x67, 1, 0, 0, 56),
    insn(0xc7, 1, 0, 0, 56),
    insn(0x65, 1, 0, 18, -1),
    insn(0xbf, 1, 8, 0, 0),
    insn(0x7, 1, 0, 0, 13),
    insn(0x2d, 9, 1, 11, 0),
    insn(0xbf, 3, 10, 0, 0),
    insn(0x7, 3, 0, 0, -17),
    insn(0xbf, 1, 6, 0, 0),
    insn(0xb7, 2, 0, 0, 13),
    insn(0xb7, 4, 0, 0, 1),
    insn(0x85, 0, 0, 0, 26),
    insn(0xb7, 7, 0, 0, 0),
    insn(0x15, 0, 0, 1, 0),
    insn(0x5, 0, 0, 143, 0),
    insn(0x71, 1, 10, -17, 0),
    insn(0x5, 0, 0, 2, 0),
    insn(0x71, 1, 1, 0, 0),
    insn(0x73, 10, 1, -17, 0),
    insn(0xb7, 2, 0, 0, 14),
    insn(0x55, 1, 0, 52, 20),
    insn(0xf, 8, 2, 0, 0),
    insn(0xbf, 1, 8, 0, 0),
    insn(0x7, 1, 0, 0, 20),
    insn(0x3d, 9, 1, 8, 0),
    insn(0xbf, 8, 10, 0, 0),
    insn(0x7, 8, 0, 0, -37),
    insn(0xbf, 1, 6, 0, 0),
    insn(0xbf, 3, 8, 0, 0),
    insn(0xb7, 4, 0, 0, 20),
    insn(0x85, 0, 0, 0, 26),
    insn(0xb7, 7, 0, 0, 0),
    insn(0x55, 0, 0, 125, 0),
    insn(0x71, 1, 8, 1, 0),
    insn(0x67, 1, 0, 0, 48),
    insn(0x71, 2, 8, 0, 0),
    insn(0xbf, 3, 2, 0, 0),
    insn(0x67, 3, 0, 0, 56),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 2, 0),
    insn(0x67, 3, 0, 0, 40),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 3, 0),
    insn(0x67, 3, 0, 0, 32),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 4, 0),
    insn(0x67, 3, 0, 0, 24),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 5, 0),
    insn(0x67, 3, 0, 0, 16),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 7, 0),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x71, 3, 8, 6, 0),
    insn(0x67, 3, 0, 0, 8),
    insn(0x4f, 1, 3, 0, 0),
    insn(0x7b, 10, 1, -16, 0),
    insn(0x15, 2, 0, 15, 255),
    insn(0xbf, 3, 10, 0, 0),
    insn(0x7, 3, 0, 0, -16),
    insn(0xbf, 1, 6, 0, 0),
    insn(0x18, 2, 0, 0, 0),
    insn(0x0, 0, 0, 0, 0),
    insn(0xb7, 4, 0, 0, 0),
    insn(0x85, 0, 0, 0, 82),
    insn(0xb7, 7, 0, 0, 1),
    insn(0x67, 0, 0, 0, 32),
    insn(0x77, 0, 0, 0, 32),
    insn(0x15, 0, 0, 89, 0),
    insn(0x18, 1, 0, 0, -2),
    insn(0x0, 0, 0, 0, 0),
    insn(0x1d, 0, 1, 1, 0),
    insn(0x5, 0, 0, 84, 0),
    insn(0xb7, 7, 0, 0, 0),
    insn(0x63, 10, 7, -4, 0),
    insn(0xbf, 2, 10, 0, 0),
    insn(0x7, 2, 0, 0, -4),
    insn(0x18, 1, 0, 0, 0),
    insn(0x0, 0, 0, 0, 0),
    insn(0x85, 0, 0, 0, 1),
    insn(0xbf, 8, 0, 0, 0),
    insn(0x15, 8, 0, 76, 0),
    insn(0xb7, 1, 0, 0, 1),
    insn(0x63, 10, 1, -4, 0),
    insn(0xbf, 2, 10, 0, 0),
    insn(0x7, 2, 0, 0, -4),
    insn(0x18, 1, 0, 0, 0),
    insn(0x0, 0, 0, 0, 0),
    insn(0x85, 0, 0, 0, 1),
    insn(0x15, 0, 0, 68, 0),
    insn(0x61, 1, 0, 0, 0),
    insn(0x61, 9, 8, 0, 0),
    insn(0x2d, 9, 1, 1, 0),
    insn(0xbf, 9, 1, 0, 0),
    insn(0x15, 9, 0, 63, 0),
    insn(0xbf, 1, 9, 0, 0),
    insn(0x67, 1, 0, 0, 32),
    insn(0x77, 1, 0, 0, 32),
    insn(0xbf, 7, 0, 0, 0),
    insn(0x61, 2, 6, 32, 0),
    insn(0x9f, 2, 1, 0, 0),
    insn(0x67, 2, 0, 0, 32),
    insn(0xc7, 2, 0, 0, 32),
    insn(0x18, 1, 0, 0, -1),
    insn(0x0, 0, 0, 0, 65535),
    insn(0x5f, 2, 1, 0, 0),
    insn(0x18, 1, 0, 0, 0),
    insn(0x0, 0, 0, 0, -16777216),
    insn(0x4f, 2, 1, 0, 0),
    insn(0x7b, 10, 2, -16, 0),
    insn(0xbf, 3, 10, 0, 0),
    insn(0x7, 3, 0, 0, -16),
    insn(0xbf, 1, 6, 0, 0),
    insn(0x18, 2, 0, 0, 0),
    insn(0x0, 0, 0, 0, 0),
    insn(0xb7, 4, 0, 0, 0),
    insn(0x85, 0, 0, 0, 82),
    insn(0xbf, 2, 7, 0, 0),
    insn(0xb7, 7, 0, 0, 1),
    insn(0x67, 0, 0, 0, 32),
    insn(0x77, 0, 0, 0, 32),
    insn(0x15, 0, 0, 36, 0),
    insn(0x18, 1, 0, 0, -2),
    insn(0x0, 0, 0, 0, 0),
    insn(0x1d, 0, 1, 1, 0),
    insn(0x5, 0, 0, 31, 0),
    insn(0x61, 1, 8, 0, 0),
    insn(0x61, 2, 2, 0, 0),
    insn(0x2d, 2, 1, 1, 0),
    insn(0xbf, 1, 2, 0, 0),
    insn(0x15, 1, 0, 26, 0),
    insn(0x67, 9, 0, 0, 32),
    insn(0x77, 9, 0, 0, 32),
    insn(0x67, 1, 0, 0, 32),
    insn(0x77, 1, 0, 0, 32),
    insn(0x1d, 1, 9, 21, 0),
    insn(0x61, 2, 6, 32, 0),
    insn(0x9f, 2, 1, 0, 0),
    insn(0x67, 2, 0, 0, 32),
    insn(0xc7, 2, 0, 0, 32),
    insn(0x18, 1, 0, 0, -1),
    insn(0x0, 0, 0, 0, 65535),
    insn(0x5f, 2, 1, 0, 0),
    insn(0x18, 1, 0, 0, 0),
    insn(0x0, 0, 0, 0, -16777216),
    insn(0x4f, 2, 1, 0, 0),
    insn(0x7b, 10, 2, -16, 0),
    insn(0xbf, 3, 10, 0, 0),
    insn(0x7, 3, 0, 0, -16),
    insn(0xbf, 1, 6, 0, 0),
    insn(0x18, 2, 0, 0, 0),
    insn(0x0, 0, 0, 0, 0),
    insn(0xb7, 4, 0, 0, 0),
    insn(0x85, 0, 0, 0, 82),
    insn(0x67, 0, 0, 0, 32),
    insn(0x77, 0, 0, 0, 32),
    insn(0x15, 0, 0, 1, 0),
    insn(0xb7, 7, 0, 0, 0),
    insn(0xbf, 0, 7, 0, 0),
    insn(0x95, 0, 0, 0, 0),
];

#[repr(C)]
#[derive(Default)]
struct MapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct MapElem {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
}

fn bpf<T>(cmd: libc::c_long, attr: &mut T) -> std::io::Result<libc::c_long> {
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, std::mem::size_of::<T>() as libc::c_uint) };
    if rc < 0 { Err(std::io::Error::last_os_error()) } else { Ok(rc) }
}

fn failed(msg: &str, err: &std::io::Error) -> String {
    format!("{msg} {}", crate::http::os_error(err))
}

pub(crate) fn link(symbol: &str, fd: RawFd) -> [Insn; 180] {
    relink(PROGRAM, symbol, fd)
}

fn relink(mut ins: [Insn; 180], symbol: &str, fd: RawFd) -> [Insn; 180] {
    for &(name, offset) in RELOCS {
        if name == symbol {
            ins[offset].regs = (ins[offset].regs & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
            ins[offset].imm = fd;
        }
    }
    ins
}

fn create(map_type: u32, key_size: u32, max_entries: u32) -> Result<OwnedFd, String> {
    let mut attr = MapCreate { map_type, key_size, value_size: key_size, max_entries, map_flags: 0 };
    let fd = bpf(BPF_MAP_CREATE, &mut attr).map_err(|e| failed("failed to create BPF map", &e))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub(crate) fn map_create(max_entries: u32) -> Result<OwnedFd, String> {
    create(BPF_MAP_TYPE_SOCKHASH, 8, max_entries)
}

pub(crate) fn counts_create() -> Result<OwnedFd, String> {
    create(BPF_MAP_TYPE_ARRAY, 4, 2)
}

fn set<K, V>(map: &OwnedFd, key: &K, value: &V) -> std::io::Result<()> {
    let mut attr = MapElem { map_fd: map.as_raw_fd() as u32, key: key as *const K as u64, value: value as *const V as u64, flags: BPF_ANY, ..MapElem::default() };
    bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
}

pub(crate) fn map_update(map: &OwnedFd, key: u64, sock: RawFd) -> Result<(), String> {
    set(map, &key, &(sock as u64)).map_err(|e| failed(&format!("quic bpf failed to update socket map key={key:x}"), &e))
}

pub(crate) fn counts_update(map: &OwnedFd, slot: u32, workers: u32) -> Result<(), String> {
    set(map, &slot, &workers).map_err(|e| failed("quic bpf failed to update worker_counts map", &e))
}

fn master() -> u32 {
    MASTER.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) const fn exported_mark(slot: u32) -> char {
    if slot == 0 { '+' } else { '-' }
}

pub(crate) fn inherited_slot(value: &str) -> Option<(u32, &str)> {
    match value.as_bytes().first() {
        Some(b'+') => Some((1, &value[1..])),
        Some(b'-') => Some((0, &value[1..])),
        _ => None,
    }
}

pub(crate) fn listen_keys(fds: &[RawFd]) -> Vec<(u64, RawFd)> {
    fds.iter().enumerate().map(|(worker, &fd)| (listen_key(worker), fd)).collect()
}

pub(crate) fn restore(sockets: &[(RawFd, SocketAddr)]) -> Result<(), String> {
    let groups = GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for (addr, map, counts) in groups.iter() {
        let fds: Vec<RawFd> = sockets.iter().filter(|s| s.1 == *addr).map(|s| s.0).collect();
        for (key, fd) in listen_keys(&fds) {
            map_update(map, key, fd)?;
        }
        counts_update(counts, master(), fds.len() as u32)?;
    }
    Ok(())
}

pub(crate) fn exit() -> Result<(), String> {
    let groups = GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    groups.iter().try_for_each(|g| counts_update(&g.2, master(), 0))
}

pub(crate) const fn listen_key(worker: usize) -> u64 {
    (0xFF << 56) | (worker as u64 & 0xFFFF_FFFF_FFFF)
}

pub(crate) fn load_program(map: &OwnedFd, counts: &OwnedFd) -> Result<OwnedFd, String> {
    let ins = link(SOCKMAP, map.as_raw_fd());
    let ins = relink(ins, COUNTS, counts.as_raw_fd());
    let mut attr = ProgLoad { prog_type: BPF_PROG_TYPE_SK_REUSEPORT, insn_cnt: ins.len() as u32, insns: ins.as_ptr() as u64, license: LICENSE.as_ptr() as u64, ..ProgLoad::default() };
    let fd = bpf(BPF_PROG_LOAD, &mut attr).map_err(|e| failed("failed to load BPF program", &e))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub(crate) fn attach(sock: RawFd, prog: &OwnedFd) -> Result<(), String> {
    let fd: libc::c_int = prog.as_raw_fd();
    let rc = unsafe { libc::setsockopt(sock, libc::SOL_SOCKET, libc::SO_ATTACH_REUSEPORT_EBPF, &fd as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    if rc == -1 { return Err(failed("quic bpf setsockopt(SO_ATTACH_REUSEPORT_EBPF) failed", &std::io::Error::last_os_error())) }
    Ok(())
}

pub(crate) fn cookie(sock: RawFd) -> Result<u64, String> {
    socket_cookie(sock).map_err(|e| failed("quic bpf getsockopt(SO_COOKIE) failed", &e))
}

pub(crate) fn socket_cookie(sock: RawFd) -> std::io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    let rc = unsafe { libc::getsockopt(sock, libc::SOL_SOCKET, libc::SO_COOKIE, &mut cookie as *mut u64 as *mut libc::c_void, &mut len) };
    if rc == -1 { return Err(std::io::Error::last_os_error()) }
    Ok(cookie)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Source {
    Old,
    New,
}

pub(crate) fn plan(config: &crate::conf::Config, old: &[SocketAddr], sockets: &[(RawFd, SocketAddr)]) -> Vec<(SocketAddr, Source, Vec<RawFd>)> {
    let mut groups: Vec<(SocketAddr, Source, Vec<RawFd>)> = Vec::new();
    for &(fd, addr) in sockets.iter().filter(|s| config.servers.iter().any(|v| v.reuseport.contains(&(s.1, true)))) {
        match groups.iter_mut().find(|g| g.0 == addr) {
            Some(g) => g.2.push(fd),
            None if old.contains(&addr) => groups.push((addr, Source::Old, vec![fd])),
            None if config.quic_bpf => groups.push((addr, Source::New, vec![fd])),
            None => {}
        }
    }
    groups
}

pub(crate) fn grouped() -> Vec<SocketAddr> {
    GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|g| g.0).collect()
}

pub(crate) fn map_size(config: &crate::conf::Config) -> u32 {
    (config.workers * 32) as u32
}

fn inheritable(map: &OwnedFd) -> Result<(), (&'static str, String)> {
    let flags = unsafe { libc::fcntl(map.as_raw_fd(), libc::F_GETFD) };
    if flags == -1 { return Err(("emerg", failed("quic bpf getfd failed", &std::io::Error::last_os_error()))) }
    if unsafe { libc::fcntl(map.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) } == -1 {
        return Err(("emerg", failed("quic bpf setfd failed", &std::io::Error::last_os_error())))
    }
    Ok(())
}

fn group(sock: RawFd, size: u32) -> Result<(OwnedFd, OwnedFd), (&'static str, String)> {
    let map = map_create(size).map_err(|e| ("alert", e))?;
    inheritable(&map)?;
    let counts = counts_create().map_err(|e| ("alert", e))?;
    inheritable(&counts)?;
    let prog = load_program(&map, &counts).map_err(|e| ("alert", e))?;
    attach(sock, &prog).map_err(|e| ("emerg", e))?;
    Ok((map, counts))
}

fn reuse(map: &OwnedFd) -> Result<OwnedFd, (&'static str, String)> {
    let fd = unsafe { libc::dup(map.as_raw_fd()) };
    if fd == -1 { return Err(("emerg", failed("quic bpf failed to duplicate bpf map descriptor", &std::io::Error::last_os_error()))) }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn keys(cookies: &[u64]) -> Vec<(u64, usize)> {
    cookies.iter().enumerate().flat_map(|(worker, &cookie)| [(cookie, worker), (listen_key(worker), worker)]).collect()
}

fn update(old: &[(SocketAddr, OwnedFd, OwnedFd)], config: &crate::conf::Config, sockets: &[(RawFd, SocketAddr)], groups: &mut Vec<(SocketAddr, OwnedFd, OwnedFd)>) -> Result<(), (&'static str, String)> {
    let addrs: Vec<SocketAddr> = old.iter().map(|g| g.0).collect();
    for (addr, source, fds) in plan(config, &addrs, sockets) {
        let (map, counts) = match old.iter().find(|g| g.0 == addr).filter(|_| source == Source::Old) {
            Some(g) => (reuse(&g.1)?, reuse(&g.2)?),
            None => group(fds[0], map_size(config))?,
        };
        groups.push((addr, map, counts));
        let (_, map, counts) = &groups[groups.len() - 1];
        let cookies = fds.iter().map(|&fd| cookie(fd).map_err(|e| ("emerg", e))).collect::<Result<Vec<_>, _>>()?;
        for (key, worker) in keys(&cookies) {
            map_update(map, key, fds[worker]).map_err(|e| ("emerg", e))?;
        }
        counts_update(counts, master(), fds.len() as u32).map_err(|e| ("emerg", e))?;
    }
    Ok(())
}

pub(crate) fn build(config: &crate::conf::Config, sockets: &[(RawFd, SocketAddr)]) -> Result<(), (&'static str, String)> {
    let mut groups = GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let old = std::mem::take(&mut *groups);
    update(&old, config, sockets, &mut groups)
}

pub(crate) const MAPS: &str = "NGINX_BPF_MAPS";

fn address(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => a.to_string(),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    }
}

fn line(slot: u32, maps: &[(RawFd, RawFd, SocketAddr)]) -> String {
    std::iter::once(exported_mark(slot).to_string()).chain(maps.iter().map(|(fd, counts, addr)| format!("{fd}#{counts}#{};", address(addr)))).collect()
}

pub(crate) fn export() -> String {
    let groups = GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    line(master(), &groups.iter().map(|g| (g.1.as_raw_fd(), g.2.as_raw_fd(), g.0)).collect::<Vec<_>>())
}

fn parse_address(text: &str) -> Option<SocketAddr> {
    text.parse().ok().or_else(|| text.strip_prefix('[').and_then(|t| t.strip_suffix(']')).unwrap_or(text).parse().ok().map(|ip| SocketAddr::new(ip, 0)))
}

pub(crate) type Inherited = (RawFd, RawFd, SocketAddr);

pub(crate) fn parse(value: &str) -> Result<Vec<Inherited>, (String, Vec<RawFd>)> {
    let mut maps = Vec::new();
    let mut fds: Vec<RawFd> = Vec::new();
    let mut start = 0;
    for (i, c) in value.char_indices() {
        let part = &value[start..i];
        match (c, fds.len()) {
            ('#', 0 | 1) => {
                let n = part.bytes().all(|c| c.is_ascii_digit()).then(|| part.parse::<RawFd>().ok()).flatten();
                let Some(n) = n else { return Err(("quic bpf failed to parse inherited map fd".to_string(), fds)) };
                fds.push(n);
            }
            (';', 2) => {
                let addr = parse_address(part).ok_or_else(|| (format!("quic bpf failed to parse inherited address '{part}'"), fds.clone()))?;
                maps.push((fds[0], fds[1], addr));
                fds.clear();
            }
            ('#' | ';', _) => return Err(("quic bpf failed to parse inherited env".to_string(), Vec::new())),
            _ => continue,
        }
        start = i + 1;
    }
    Ok(maps)
}

pub(crate) fn import(inheriting: bool) -> Result<(), (&'static str, String)> {
    let Some(value) = std::env::var_os(MAPS).filter(|_| inheriting) else { return Ok(()) };
    let value = value.to_string_lossy();
    let Some((slot, value)) = inherited_slot(&value) else { return Err(("emerg", "quic bpf failed to parse inherited env".to_string())) };
    let maps = parse(value).map_err(|(msg, fds)| {
        for fd in fds { unsafe { libc::close(fd); } }
        ("emerg", msg)
    })?;
    MASTER.store(slot, std::sync::atomic::Ordering::Relaxed);
    let mut groups = GROUPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    groups.extend(maps.into_iter().map(|(fd, counts, addr)| (addr, unsafe { OwnedFd::from_raw_fd(fd) }, unsafe { OwnedFd::from_raw_fd(counts) })));
    Ok(())
}

pub(crate) const RELOAD_FAILED: &str = "ngx_quic_bpf_module failed to initialize properly, ignored.please check limits and note that nginx state now can be inconsistent and restart may be required";

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> crate::conf::Config {
        crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()
    }

    #[test]
    fn maps_are_exported_in_nginx_format_and_read_back() {
        let a: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let b: SocketAddr = "[::1]:8444".parse().unwrap();
        let maps = [(7, 8, a), (12, 13, b)];
        assert_eq!(line(0, &maps), "+7#8#127.0.0.1:8443;12#13#[::1]:8444;");
        assert_eq!(line(1, &maps), "-7#8#127.0.0.1:8443;12#13#[::1]:8444;");
        assert_eq!(line(0, &[]), "+");
        assert_eq!(inherited_slot(&line(0, &maps)).map(|(slot, rest)| (slot, parse(rest))), Some((1, Ok(maps.to_vec()))));
        assert_eq!(inherited_slot(&line(1, &maps)).map(|(slot, rest)| (slot, parse(rest))), Some((0, Ok(maps.to_vec()))));
        assert_eq!(inherited_slot("7#8#127.0.0.1:8443;"), None);
        assert_eq!(inherited_slot(""), None);
        assert_eq!(parse(""), Ok(vec![]));
        assert_eq!(parse("7#8#127.0.0.1:8443;12"), Ok(vec![(7, 8, a)]));
        assert_eq!(parse("7#8#127.0.0.1;"), Ok(vec![(7, 8, "127.0.0.1:0".parse().unwrap())]));
    }

    #[test]
    fn inherited_maps_are_refused_as_nginx_does() {
        let env = || -> Result<Vec<Inherited>, (String, Vec<RawFd>)> { Err(("quic bpf failed to parse inherited env".to_string(), vec![])) };
        assert_eq!(parse("7;"), env());
        assert_eq!(parse("7#127.0.0.1:8443;"), env());
        assert_eq!(parse("7#8#9#127.0.0.1:8443;"), env());
        assert_eq!(parse("7#8#127.0.0.1:8443;;"), env());
        assert_eq!(parse("x#8#127.0.0.1:8443;"), Err(("quic bpf failed to parse inherited map fd".to_string(), vec![])));
        assert_eq!(parse("-7#8#127.0.0.1:8443;"), Err(("quic bpf failed to parse inherited map fd".to_string(), vec![])));
        assert_eq!(parse("#8#127.0.0.1:8443;"), Err(("quic bpf failed to parse inherited map fd".to_string(), vec![])));
        assert_eq!(parse("7#x#127.0.0.1:8443;"), Err(("quic bpf failed to parse inherited map fd".to_string(), vec![7])));
        assert_eq!(parse("7#8#localhost:8443;"), Err(("quic bpf failed to parse inherited address 'localhost:8443'".to_string(), vec![7, 8])));
    }

    #[test]
    fn a_reused_map_stays_open_across_exec() {
        let map = OwnedFd::from(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        assert!(unsafe { libc::fcntl(map.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0);
        let kept = reuse(&map).unwrap();
        assert_eq!(unsafe { libc::fcntl(kept.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn groups_every_quic_reuseport_address_with_quic_bpf_on() {
        let a: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:8444".parse().unwrap();
        let c: SocketAddr = "127.0.0.1:8445".parse().unwrap();
        let http = format!("events {{ }} http {{ server {{ ssl_reject_handshake on; listen {a} quic reuseport; listen {b} quic; listen {c} reuseport; }} }}");
        let sockets = [(3, a), (4, a), (5, b), (6, a)];
        let on = config(&format!("worker_processes 3; quic_bpf on; {http}"));
        assert!(on.quic_bpf);
        assert_eq!(plan(&on, &[], &sockets), [(a, Source::New, vec![3, 4, 6])]);
        assert_eq!(map_size(&on), 96);
        assert_eq!(map_size(&config(&format!("quic_bpf on; {http}"))), 32);
        let off = config(&format!("worker_processes 3; quic_bpf off; {http}"));
        assert!(!off.quic_bpf);
        assert!(plan(&off, &[], &sockets).is_empty());
        assert!(plan(&config(&format!("worker_processes 3; {http}")), &[], &sockets).is_empty());
        assert!(build(&off, &sockets).is_ok());
    }

    #[test]
    fn build_is_refused_without_bpf_privileges() {
        if unsafe { libc::geteuid() } == 0 { return }
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let on = config(&format!("quic_bpf on; events {{ }} http {{ server {{ ssl_reject_handshake on; listen {addr} quic reuseport; }} }}"));
        assert_eq!(build(&on, &[(sock.as_raw_fd(), addr)]), Err(("alert", "failed to create BPF map (1: Operation not permitted)".to_string())));
        assert!(GROUPS.lock().unwrap().is_empty());
    }

    #[test]
    fn reload_reuses_the_old_group_of_an_address_even_with_quic_bpf_off() {
        let a: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:8444".parse().unwrap();
        let gone: SocketAddr = "127.0.0.1:8446".parse().unwrap();
        let http = format!("events {{ }} http {{ server {{ ssl_reject_handshake on; listen {a} quic reuseport; listen {b} quic reuseport; }} }}");
        let sockets = [(7, a), (8, a), (9, b), (10, b)];
        let on = config(&format!("worker_processes 2; quic_bpf on; {http}"));
        let off = config(&format!("worker_processes 2; quic_bpf off; {http}"));
        let unset = config(&format!("worker_processes 2; {http}"));
        assert_eq!(plan(&on, &[a, gone], &sockets), [(a, Source::Old, vec![7, 8]), (b, Source::New, vec![9, 10])]);
        assert_eq!(plan(&off, &[a, gone], &sockets), [(a, Source::Old, vec![7, 8])]);
        assert_eq!(plan(&unset, &[b], &sockets), [(b, Source::Old, vec![9, 10])]);
        assert!(plan(&off, &[gone], &sockets).is_empty());
    }

    #[test]
    fn reload_adds_the_new_sockets_to_a_duplicate_of_the_old_map() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let off = config(&format!("quic_bpf off; events {{ }} http {{ server {{ ssl_reject_handshake on; listen {addr} quic reuseport; }} }}"));
        let fake = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let fake_fd = fake.as_raw_fd();
        let fake_counts = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let old = vec![(addr, fake, fake_counts)];
        let mut groups = Vec::new();
        let key = cookie(sock.as_raw_fd()).unwrap();
        let (level, msg) = update(&old, &off, &[(sock.as_raw_fd(), addr)], &mut groups).unwrap_err();
        assert_eq!(level, "emerg");
        assert!(msg.starts_with(&format!("quic bpf failed to update socket map key={key:x} (")), "{msg}");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].0, addr);
        assert_ne!(groups[0].1.as_raw_fd(), fake_fd);
        assert_eq!(unsafe { libc::fcntl(groups[0].1.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        let mut none = Vec::new();
        assert!(update(&[], &off, &[(sock.as_raw_fd(), addr)], &mut none).is_ok());
        assert!(none.is_empty());
        assert_eq!(RELOAD_FAILED.matches("ignored.please").count(), 1);
    }

    fn bytes(ins: &[Insn]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in ins {
            out.extend([i.code, i.regs]);
            out.extend(i.off.to_le_bytes());
            out.extend(i.imm.to_le_bytes());
        }
        out
    }

    fn fnv(data: &[u8]) -> u64 {
        data.iter().fold(0xcbf29ce484222325, |h, &b| (h ^ b as u64).wrapping_mul(0x100000001b3))
    }

    #[test]
    fn program_is_nginx_reuseport_helper() {
        assert_eq!(std::mem::size_of::<Insn>(), 8);
        assert_eq!(PROGRAM.len(), 180);
        assert_eq!(RELOCS, &[("ngx_quic_sockmap", 81), ("ngx_quic_worker_counts", 97), ("ngx_quic_worker_counts", 106), ("ngx_quic_sockmap", 133), ("ngx_quic_sockmap", 170)]);
        assert_eq!(fnv(&bytes(&PROGRAM)), 0xba730aefe5b37f9d);
        for &(_, offset) in RELOCS {
            assert_eq!(PROGRAM[offset].code, 0x18);
            assert_eq!(PROGRAM[offset + 1], insn(0, 0, 0, 0, 0));
        }
        assert_eq!(PROGRAM[179], insn(0x95, 0, 0, 0, 0));
    }

    #[test]
    fn link_rewrites_only_the_map_load() {
        let ins = relink(link(SOCKMAP, 42), COUNTS, 43);
        for (i, (a, b)) in PROGRAM.iter().zip(ins.iter()).enumerate() {
            if RELOCS.iter().any(|r| r.1 == i) { continue }
            assert_eq!(a, b, "instruction {i}");
        }
        for &(name, offset) in RELOCS {
            assert_eq!(ins[offset].code, 0x18);
            assert_eq!(ins[offset].dst(), PROGRAM[offset].dst());
            assert_eq!(ins[offset].src(), BPF_PSEUDO_MAP_FD);
            assert_eq!(ins[offset].imm, if name == SOCKMAP { 42 } else { 43 });
            assert_eq!(ins[offset].off, 0);
        }
        assert_eq!(link("other", 42), PROGRAM);
    }

    fn select(hash: u32, counts: [u32; 2], map: &std::collections::HashMap<u64, RawFd>) -> Option<RawFd> {
        let (n, m) = (counts[0].max(counts[1]), counts[0].min(counts[1]));
        if n == 0 { return None }
        map.get(&listen_key((hash % n) as usize)).copied().or_else(|| (m != 0 && m != n).then(|| map.get(&listen_key((hash % m) as usize)).copied()).flatten())
    }

    #[test]
    fn rollback_gives_new_clients_back_to_the_old_master_workers() {
        let mut map: std::collections::HashMap<u64, RawFd> = listen_keys(&[10, 11]).into_iter().collect();
        let mut counts = [2, 0];
        assert!((0..8).all(|h| select(h, counts, &map).is_some_and(|fd| [10, 11].contains(&fd))));
        map.extend(listen_keys(&[20, 21, 22]));
        counts[inherited_slot("+").unwrap().0 as usize] = 3;
        assert_eq!(counts, [2, 3]);
        assert!((0..8).all(|h| select(h, counts, &map).is_some_and(|fd| [20, 21, 22].contains(&fd))));
        map.retain(|_, fd| *fd < 20);
        counts[1] = 0;
        assert_eq!(select(0, counts, &map), None);
        map.extend(listen_keys(&[10, 11]));
        assert!((0..8).all(|h| select(h, counts, &map).is_some_and(|fd| [10, 11].contains(&fd))));
        counts[1] = 3;
        assert!((0..8).all(|h| select(h, counts, &map).is_some_and(|fd| [10, 11].contains(&fd))));
    }

    #[test]
    fn every_worker_socket_is_keyed_by_cookie_and_by_listen_key() {
        assert_eq!(listen_key(0), 0xFF00_0000_0000_0000);
        assert_eq!(listen_key(3), 0xFF00_0000_0000_0003);
        assert_eq!(listen_key(0x1_0000_0000_0000), 0xFF00_0000_0000_0000);
        assert_eq!(keys(&[0x21, 0x22]), [(0x21, 0), (listen_key(0), 0), (0x22, 1), (listen_key(1), 1)]);
        assert!(keys(&[]).is_empty());
        let wide = |i: usize| -> u64 { ((PROGRAM[i + 1].imm as u32 as u64) << 32) | PROGRAM[i].imm as u32 as u64 };
        for (mask, key) in [(123, 126), (160, 163)] {
            assert_eq!((PROGRAM[mask].code, PROGRAM[key].code), (0x18, 0x18));
            assert_eq!(wide(mask), 0xFFFF_FFFF_FFFF);
            assert_eq!(wide(key), listen_key(0));
        }
    }

    #[test]
    fn cookie_of_fresh_udp_socket_is_set() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_ne!(cookie(sock.as_raw_fd()).unwrap(), 0);
        assert_eq!(cookie(-1).unwrap_err(), "quic bpf getsockopt(SO_COOKIE) failed (9: Bad file descriptor)");
    }
}
