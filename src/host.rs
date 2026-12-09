pub trait Host {
    fn root(&self) -> bool;
    fn cpus(&self) -> usize;
    fn page_size(&self) -> u64;
    fn cacheline(&self) -> u64;
    fn hostname(&self) -> Option<String>;
    fn user(&self, name: &str) -> std::io::Result<libc::uid_t>;
    fn group(&self, name: &str) -> std::io::Result<libc::gid_t>;
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>>;
    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr>;
}

pub struct Os;

impl Host for Os {
    fn root(&self) -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn cpus(&self) -> usize {
        unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as usize
    }

    fn page_size(&self) -> u64 {
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
    }

    fn cacheline(&self) -> u64 {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let size = unsafe { libc::sysconf(libc::_SC_LEVEL1_DCACHE_LINESIZE) };
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let size = 0;
        if size > 0 { size as u64 } else { 64 }
    }

    fn hostname(&self) -> Option<String> {
        let mut buf = [0u8; 256];
        (unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0).then(|| String::from_utf8_lossy(buf.split(|&b| b == 0).next().unwrap_or_default()).into_owned())
    }

    fn user(&self, name: &str) -> std::io::Result<libc::uid_t> {
        let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::last_os_error())?;
        let pwd = unsafe { *libc::__errno_location() = 0; libc::getpwnam(name.as_ptr()) };
        if pwd.is_null() { return Err(std::io::Error::last_os_error()) }
        Ok(unsafe { (*pwd).pw_uid })
    }

    fn group(&self, name: &str) -> std::io::Result<libc::gid_t> {
        let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::last_os_error())?;
        let grp = unsafe { *libc::__errno_location() = 0; libc::getgrnam(name.as_ptr()) };
        if grp.is_null() { return Err(std::io::Error::last_os_error()) }
        Ok(unsafe { (*grp).gr_gid })
    }

    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map(Iterator::collect)
    }

    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr> {
        use std::net::IpAddr;
        let Ok(c) = std::ffi::CString::new(name) else { return Vec::new() };
        let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
        (hints.ai_family, hints.ai_socktype, hints.ai_flags) = (libc::AF_UNSPEC, libc::SOCK_STREAM, libc::AI_ADDRCONFIG);
        let (mut list, mut ips) = (std::ptr::null_mut(), Vec::<IpAddr>::new());
        if unsafe { libc::getaddrinfo(c.as_ptr(), std::ptr::null(), &hints, &mut list) } != 0 { return Vec::new(); }
        let mut at = list;
        while let Some(ai) = unsafe { at.as_ref() } {
            let v4 = || IpAddr::from(unsafe { *(ai.ai_addr as *const libc::sockaddr_in) }.sin_addr.s_addr.to_ne_bytes());
            let v6 = || IpAddr::from(unsafe { *(ai.ai_addr as *const libc::sockaddr_in6) }.sin6_addr.s6_addr);
            ips.extend(if ai.ai_family == libc::AF_INET { Some(v4()) } else { (ai.ai_family == libc::AF_INET6).then(v6) });
            at = ai.ai_next;
        }
        unsafe { libc::freeaddrinfo(list) };
        ips
    }
}
