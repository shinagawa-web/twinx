//! The binary upgrade of nginx: on SIGUSR2 the master renames its pid file to `<pid>.oldbin` and
//! runs its binary again, with the descriptors of its listening sockets in the NGINX environment
//! variable ("fd;fd;"); the new master takes those sockets instead of binding its own.

use std::ffi::{CString, OsString};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use libc::pid_t;

const VAR: &str = "NGINX";

/// The sockets a new master inherits from the old one.
#[derive(Default)]
pub struct Inherited {
    pub stream: Vec<(TcpListener, SocketAddr)>,
    pub datagram: Vec<(UdpSocket, SocketAddr)>,
}

impl Inherited {
    /// The addresses of the inherited unix sockets, which the new master leaves in place on its
    /// exit while the old master runs.
    pub fn unix(&self) -> Vec<SocketAddr> {
        self.stream.iter().map(|s| s.1).filter(crate::unix::is).collect()
    }
}

/// The path of the old master's pid file while a new binary runs: nginx's NGX_OLDPID_EXT.
pub fn oldbin(pid: &Path) -> PathBuf {
    let mut name = pid.as_os_str().to_owned();
    name.push(".oldbin");
    name.into()
}

/// Reads the NGINX variable as ngx_add_inherited_sockets does: socket numbers, each ended by ";"
/// or ":". The first bad number stops the reading, with nginx's message for it.
pub fn parse(value: &str) -> (Vec<RawFd>, Option<String>) {
    let mut fds = Vec::new();
    let mut rest = value;
    while let Some(end) = rest.find([';', ':']) {
        match rest[..end].parse::<RawFd>().ok().filter(|_| rest[..end].bytes().all(|b| b.is_ascii_digit())) {
            Some(fd) => fds.push(fd),
            None => return (fds, Some(format!("invalid socket number \"{rest}\" in {VAR} environment variable, ignoring the rest of the variable"))),
        }
        rest = &rest[end + 1..];
    }
    let bad = (!rest.is_empty()).then(|| format!("invalid socket number \"{rest}\" in {VAR} environment variable, ignoring"));
    (fds, bad)
}

/// The sockets the NGINX variable names, if it is set, with the notices nginx logs on them.
pub fn inherit(notices: &mut Vec<(&'static str, String)>) -> Option<Inherited> {
    std::env::var(VAR).ok().map(|value| take(&value, notices))
}

fn take(value: &str, notices: &mut Vec<(&'static str, String)>) -> Inherited {
    notices.push(("notice", format!("using inherited sockets from \"{value}\"")));
    let (fds, bad) = parse(value);
    notices.extend(bad.map(|m| ("emerg", m)));
    let mut inherited = Inherited::default();
    for fd in fds {
        // SAFETY: the old master passed this descriptor to this process for it to own.
        let socket = unsafe { socket2::Socket::from_raw_fd(fd) };
        let addr = socket.local_addr().ok().and_then(|a| a.as_socket().or_else(|| a.as_pathname().map(crate::unix::addr)));
        let Some(addr) = addr else {
            notices.push(("crit", format!("getsockname() of the inherited socket #{fd} failed")));
            std::mem::forget(socket);
            continue;
        };
        // Sockets passed on are open across exec; a new master's own are not.
        let _ = socket.set_cloexec(true);
        if socket.r#type().ok() == Some(socket2::Type::DGRAM) { inherited.datagram.push((socket.into(), addr)) } else { inherited.stream.push((socket.into(), addr)) }
    }
    inherited
}

/// Runs the binary this master was started as, with its arguments and its listening sockets, as
/// ngx_exec_new_binary does: the pid file becomes `<pid>.oldbin` first and is renamed back if the
/// new process cannot start. Returns the new process's id.
pub fn exec(config: &crate::conf::Config, fds: &[RawFd]) -> Result<pid_t, String> {
    let pid = &config.pid;
    let args: Vec<CString> = std::env::args_os().filter_map(|a| CString::new(a.into_vec()).ok()).collect();
    let Some(path) = args.first().cloned() else { return Err("no binary to execute".into()) };
    let value: String = fds.iter().map(|fd| format!("{fd};")).collect();
    // As ngx_exec_new_binary: what "env" names and TZ (ngx_set_environment), and the sockets.
    let env: Vec<CString> = config.environment(std::env::vars_os()).into_iter().filter(|(k, _)| k != VAR).chain([(VAR.into(), value.into())])
        .filter_map(|(k, v): (OsString, OsString)| CString::new([k.into_vec(), b"=".to_vec(), v.into_vec()].concat()).ok()).collect();
    let argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).chain([std::ptr::null()]).collect();
    let envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).chain([std::ptr::null()]).collect();
    let old = oldbin(pid);
    let shown = path.to_string_lossy();
    std::fs::rename(pid, &old).map_err(|e| format!("rename() {} to {} failed {} before executing new binary process \"{shown}\"", pid.display(), old.display(), crate::http::os_error(&e)))?;
    // SAFETY: the master has no other threads; the child only clears flags on its own descriptors
    // and replaces itself, with strings and arrays made before the fork.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: as above.
        unsafe {
            fds.iter().for_each(|&fd| { libc::fcntl(fd, libc::F_SETFD, 0); });
            libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        }
        let e = std::io::Error::last_os_error();
        crate::alert(config, &format!("execve() failed while executing new binary process \"{shown}\" {}", crate::http::os_error(&e)));
        // SAFETY: the child ends without running the master's exit handlers.
        unsafe { libc::_exit(1) }
    }
    if child == -1 {
        let e = std::io::Error::last_os_error();
        let mut msg = format!("fork() failed while spawning \"new binary process\" {}", crate::http::os_error(&e));
        if let Err(e) = std::fs::rename(&old, pid) {
            msg += &format!("\nrename() {} back to {} failed {} after an attempt to execute new binary process \"{shown}\"", old.display(), pid.display(), crate::http::os_error(&e));
        }
        return Err(msg)
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn reads_the_socket_numbers_as_nginx_does() {
        assert_eq!(parse("3;4:5;"), (vec![3, 4, 5], None));
        assert_eq!(parse(""), (vec![], None));
        assert_eq!(parse("3;x;4;"), (vec![3], Some("invalid socket number \"x;4;\" in NGINX environment variable, ignoring the rest of the variable".into())));
        assert_eq!(parse("3;-4;"), (vec![3], Some("invalid socket number \"-4;\" in NGINX environment variable, ignoring the rest of the variable".into())));
        assert_eq!(parse("3;4"), (vec![3], Some("invalid socket number \"4\" in NGINX environment variable, ignoring".into())));
    }

    #[test]
    fn the_old_pid_file_is_named_as_in_nginx() {
        assert_eq!(oldbin(Path::new("/t/nginx.pid")), Path::new("/t/nginx.pid.oldbin"));
    }

    #[test]
    fn inherited_sockets_keep_their_addresses_and_kinds() {
        let dir = std::env::temp_dir().join(format!("twinx-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("u.sock");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let unix = crate::unix::bind(&sock, 8).unwrap();
        let (t, u) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
        let fds = [tcp, unix].map(std::os::fd::IntoRawFd::into_raw_fd);
        let file = std::fs::File::open("/dev/null").unwrap();
        let value = format!("{};{};{};{};", fds[0], fds[1], std::os::fd::IntoRawFd::into_raw_fd(udp), file.as_raw_fd());
        let mut notices = Vec::new();
        let got = take(&value, &mut notices);
        let not_a_socket = format!("getsockname() of the inherited socket #{} failed", file.as_raw_fd());
        assert_eq!(notices, [("notice", format!("using inherited sockets from \"{value}\"")), ("crit", not_a_socket)]);
        // A descriptor that is not a socket is left as it was.
        assert_ne!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) }, -1);
        let stream: Vec<_> = got.stream.iter().map(|s| s.1).collect();
        assert_eq!(stream, [t, crate::unix::addr(&sock)]);
        assert_eq!(got.datagram.iter().map(|s| s.1).collect::<Vec<_>>(), [u]);
        assert_eq!(got.unix(), [crate::unix::addr(&sock)]);
        assert!(got.stream.iter().all(|s| unsafe { libc::fcntl(s.0.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
