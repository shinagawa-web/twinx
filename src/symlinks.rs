use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub use twinx_engine::symlinks::*;

fn at(dir: RawFd, name: &[u8], flags: i32) -> Result<OwnedFd> {
    let name = CString::new(name).map_err(|_| Error::from_raw_os_error(libc::ENOENT))?;
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 { return Err(Error::last_os_error()) }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn owner(fd: RawFd, name: Option<&[u8]>) -> Result<libc::uid_t> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let done = match name {
        None => unsafe { libc::fstat(fd, &mut st) },
        Some(name) => {
            let name = CString::new(name).map_err(|_| Error::from_raw_os_error(libc::ENOENT))?;
            unsafe { libc::fstatat(fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
        }
    };
    if done != 0 { return Err(Error::last_os_error()) }
    Ok(st.st_uid)
}

fn is_link(fd: RawFd) -> Result<bool> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 { return Err(Error::last_os_error()) }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFLNK)
}

fn component(dir: RawFd, name: &[u8], flags: i32, mode: u8) -> Result<OwnedFd> {
    if mode != IF_NOT_OWNER { return at(dir, name, flags | libc::O_NOFOLLOW) }
    let fd = at(dir, name, flags)?;
    if owner(fd.as_raw_fd(), None)? != owner(dir, Some(name))? { return Err(Error::from_raw_os_error(libc::ELOOP)) }
    Ok(fd)
}

pub fn from(path: &[u8], from: &[u8]) -> Option<usize> {
    if from.is_empty() || !path.starts_with(from) { return None }
    if from.len() == path.len() { return Some(from.len()) }
    if path[from.len()] == b'/' { return Some(from.len()) }
    (from[from.len() - 1] == b'/').then(|| from.len() - 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walk { pub mode: u8, pub from: Option<usize> }

impl Walk {
    pub fn open(self, path: &Path, last: i32) -> Result<(File, Metadata)> {
        let file = File::from(open(path, self.mode, self.from, last)?);
        file.metadata().map(|meta| (file, meta))
    }
}

pub fn open(path: &Path, mode: u8, from: Option<usize>, last: i32) -> Result<OwnedFd> {
    let b = path.as_os_str().as_bytes();
    let (mut dir, mut p) = match from {
        Some(n) if n > 0 => (Some(at(libc::AT_FDCWD, &b[..n], libc::O_PATH)?), n + 1),
        _ if b.first() == Some(&b'/') => (Some(at(libc::AT_FDCWD, b"/", libc::O_PATH)?), 1),
        _ => (None, 0),
    };
    let fd = |d: &Option<OwnedFd>| d.as_ref().map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    while let Some(n) = b[p.min(b.len())..].iter().position(|&c| c == b'/') {
        if n > 0 { dir = Some(component(fd(&dir), &b[p..p + n], libc::O_PATH, mode)?); }
        p += n + 1;
    }
    match &b[p.min(b.len())..] {
        b"" => at(fd(&dir), b".", last),
        name => {
            let fd = component(fd(&dir), name, last, mode)?;
            if mode == ON && last & libc::O_PATH != 0 && is_link(fd.as_raw_fd())? { return Err(Error::from_raw_os_error(libc::ELOOP)) }
            Ok(fd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_is_where_the_checked_part_starts() {
        assert_eq!(from(b"/a/b/c", b"/a/b"), Some(4));
        assert_eq!(from(b"/a/b/c", b"/a/b/"), Some(4));
        assert_eq!(from(b"/a/b", b"/a/b"), Some(4));
        assert_eq!(from(b"/a/bc", b"/a/b"), None);
        assert_eq!(from(b"/a/b", b"/x"), None);
        assert_eq!(from(b"/a/b", b""), None);
    }

    #[test]
    fn symlinks_are_refused_on_the_way() {
        let dir = std::env::temp_dir().join(format!("twinx-symlinks-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("d/f"), b"x").unwrap();
        std::os::unix::fs::symlink("f", dir.join("d/l")).unwrap();
        std::os::unix::fs::symlink("d", dir.join("dl")).unwrap();
        let open = |p: &str, mode, from| open(&dir.join(p), mode, from, libc::O_RDONLY).map_err(|e| e.raw_os_error());
        assert!(open("d/f", ON, None).is_ok());
        assert!(open(".//d/./f", ON, None).is_ok());
        assert_eq!(open("d/l", ON, None).err(), Some(Some(libc::ELOOP)));
        assert!(open("d/l", IF_NOT_OWNER, None).is_ok());
        assert_eq!(super::open(&dir.join("d/l"), ON, None, libc::O_PATH).err().and_then(|e| e.raw_os_error()), Some(libc::ELOOP));
        assert!(super::open(&dir.join("d/f"), ON, None, libc::O_PATH).is_ok());
        assert!(open("dl/f", ON, None).is_err());
        assert!(open("d/f/", ON, None).is_err());
        let n = dir.join("dl").as_os_str().len();
        assert!(open("dl/f", ON, Some(n)).is_ok());
        assert!(open("dl/l", ON, Some(n)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
