pub use twinx_engine::host::Host;

pub struct Os;

pub struct AsRoot;

impl Host for AsRoot {
    fn accounts(&self) -> bool { false }
    fn root(&self) -> bool { true }
    fn open_files(&self) -> Option<u64> { Os.open_files() }
    fn cpus(&self) -> usize { Os.cpus() }
    fn page_size(&self) -> u64 { Os.page_size() }
    fn cacheline(&self) -> u64 { Os.cacheline() }
    fn hostname(&self) -> Option<String> { Os.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { Os.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { Os.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { Os.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr> { Os.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { Os.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { Os.files() }
}

pub struct Offline;

impl Host for Offline {
    #[cfg(test)]
    fn default_access_log(&self) -> &str { Os.default_access_log() }

    fn accounts(&self) -> bool { false }
    fn root(&self) -> bool { Os.root() }
    fn open_files(&self) -> Option<u64> { Os.open_files() }
    fn cannot_open(&self, path: &std::path::Path) -> Option<(i32, &'static str)> { Os.cannot_open(path) }
    fn cannot_open_default(&self, path: &std::path::Path) -> Option<(i32, &'static str)> { Os.cannot_open_default(path) }
    fn dangles(&self, path: &std::path::Path, made: &[&std::path::Path]) -> bool { Os.dangles(path, made) }
    fn cpus(&self) -> usize { Os.cpus() }
    fn page_size(&self) -> u64 { Os.page_size() }
    fn cacheline(&self) -> u64 { Os.cacheline() }
    fn hostname(&self) -> Option<String> { Os.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { Os.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { Os.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { Os.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr> { Os.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { Os.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { Os.files() }
}

fn directory_refused(path: &std::path::Path) -> Option<(i32, &'static str)> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty())?;
    let code = match std::fs::metadata(dir) {
        Ok(found) if found.is_dir() => {
            let directory = path.as_os_str().as_encoded_bytes().ends_with(b"/") || path.is_dir();
            return directory.then_some((libc::EISDIR, "Is a directory"));
        }
        Ok(_) => libc::ENOTDIR,
        Err(e) => e.raw_os_error()?,
    };
    match code {
        libc::ENOENT => Some((code, "No such file or directory")),
        libc::ENOTDIR => Some((code, "Not a directory")),
        _ => None,
    }
}

fn entry(path: &std::path::Path) -> std::path::PathBuf {
    let parent = path.parent().and_then(|dir| dir.canonicalize().ok());
    parent.zip(path.file_name()).map_or_else(|| path.components().collect(), |(dir, name)| dir.join(name))
}

fn link_to_nothing(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut at = entry(path);
    let missing = std::fs::metadata(&at).is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT));
    if !missing || !at.is_symlink() { return None }
    while let Ok(to) = std::fs::read_link(&at) { at = entry(&at.parent()?.join(to)) }
    Some(at)
}

pub struct Prefixed<H, F = crate::disk::Prefixed>(pub H, pub F);

impl<H: Host, F: crate::config::Files> Host for Prefixed<H, F> {
    #[cfg(test)]
    fn default_access_log(&self) -> &str { self.0.default_access_log() }

    fn accounts(&self) -> bool { self.0.accounts() }
    fn root(&self) -> bool { self.0.root() }
    fn open_files(&self) -> Option<u64> { self.0.open_files() }
    fn cannot_open(&self, path: &std::path::Path) -> Option<(i32, &'static str)> { self.0.cannot_open(path) }
    fn cannot_open_default(&self, path: &std::path::Path) -> Option<(i32, &'static str)> { self.0.cannot_open_default(path) }
    fn dangles(&self, path: &std::path::Path, made: &[&std::path::Path]) -> bool { self.0.dangles(path, made) }
    fn cpus(&self) -> usize { self.0.cpus() }
    fn page_size(&self) -> u64 { self.0.page_size() }
    fn cacheline(&self) -> u64 { self.0.cacheline() }
    fn hostname(&self) -> Option<String> { self.0.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { self.0.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { self.0.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { self.0.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr> { self.0.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { self.0.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { &self.1 }
}

impl Host for Os {
    #[cfg(test)]
    fn default_access_log(&self) -> &str { "/dev/null" }

    fn cannot_open(&self, path: &std::path::Path) -> Option<(i32, &'static str)> { directory_refused(path) }

    fn dangles(&self, path: &std::path::Path, made: &[&std::path::Path]) -> bool {
        link_to_nothing(path).is_some_and(|to| !made.iter().any(|made| entry(made) == to))
    }

    fn root(&self) -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn cpus(&self) -> usize {
        unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as usize
    }

    #[allow(clippy::unnecessary_cast)]
    fn open_files(&self) -> Option<u64> {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0).then_some(limit.rlim_cur as u64)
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

    fn user(&self, name: &str) -> std::io::Result<u32> {
        let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::last_os_error())?;
        let pwd = unsafe { *libc::__errno_location() = 0; libc::getpwnam(name.as_ptr()) };
        if pwd.is_null() { return Err(std::io::Error::last_os_error()) }
        Ok(unsafe { (*pwd).pw_uid })
    }

    fn group(&self, name: &str) -> std::io::Result<u32> {
        let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::last_os_error())?;
        let grp = unsafe { *libc::__errno_location() = 0; libc::getgrnam(name.as_ptr()) };
        if grp.is_null() { return Err(std::io::Error::last_os_error()) }
        Ok(unsafe { (*grp).gr_gid })
    }

    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let addrs: Vec<_> = self.addrinfo(host).into_iter().map(|ip| std::net::SocketAddr::new(ip, port)).collect();
        if addrs.is_empty() { Err(std::io::ErrorKind::NotFound.into()) } else { Ok(addrs) }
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

    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> {
        Ok(Box::new(crate::shm::Trial::new(usize::try_from(size).unwrap_or(usize::MAX))?))
    }

    fn files(&self) -> &dyn crate::config::Files {
        &crate::disk::Disk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_cannot_be_opened_without_its_directory_and_none_is_created() {
        let dir = std::env::temp_dir().join(format!("twinx-cannot-open-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("file"), "").unwrap();
        assert_eq!(Os.cannot_open(&dir.join("none/a.log")), Some((2, "No such file or directory")));
        assert_eq!(Os.cannot_open(&dir.join("file/a.log")), Some((20, "Not a directory")));
        assert_eq!(Os.cannot_open(&dir.join("file/b/a.log")), Some((20, "Not a directory")));
        assert_eq!([dir.clone(), dir.join("")].map(|p| Os.cannot_open(&p)), [Some((21, "Is a directory")); 2]);
        assert_eq!(Os.cannot_open_default(&dir.join("none/a.log")), None);
        assert_eq!([dir.join("a.log"), dir.join("file"), "a.log".into()].map(|p| Os.cannot_open(&p)), [None; 3]);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_link_dangles_unless_it_leads_to_something_there_or_made() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("twinx-dangles-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("real")).unwrap();
        for (to, link) in [("none", "l"), ("l", "ll"), ("/twinx-none/x", "far"), ("real", "ok"), ("self", "self"), ("ok/../new", "up")] { symlink(to, dir.join(link)).unwrap() }
        for (path, dangles) in [("l", true), ("l/", true), ("ll", true), ("far", true), ("up", true), ("ok", false), ("self", false), ("real", false), ("none", false), ("l/c", false)] {
            assert_eq!(Os.dangles(&dir.join(path), &[]), dangles, "{path}");
        }
        let made = |path: &str, made: &str| Os.dangles(&dir.join(path), &[&dir.join(made)]);
        assert_eq!([made("l", "none"), made("ll", "none"), made("l", "none/"), made("l", "ok/../none"), made("up", "new")], [false; 5]);
        assert!(made("l", "other"));
        let prefixed = Prefixed(Os, crate::disk::Prefixed("/p".into()));
        assert!(prefixed.dangles(&dir.join("l"), &[]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolve_asks_getaddrinfo_as_nginx_does() {
        assert_eq!(Os.resolve("127.0.0.1", 80).unwrap(), [std::net::SocketAddr::from(([127, 0, 0, 1], 80))]);
        let local: Vec<_> = Os.addrinfo("localhost").into_iter().map(|ip| std::net::SocketAddr::new(ip, 82)).collect();
        assert_eq!(Os.resolve("localhost", 82).unwrap(), local);
        assert!(Os.resolve("a\0b", 80).is_err());
        assert!(Os.resolve("no-such-host.invalid", 80).is_err());
    }
}
