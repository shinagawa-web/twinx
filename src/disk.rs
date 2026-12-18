use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::config::Unread;

pub struct Disk;

fn reason(e: &std::io::Error) -> (i32, String) {
    (e.raw_os_error().unwrap_or(0), e.to_string().split(" (os error").next().unwrap_or_default().to_string())
}

impl crate::config::Files for Disk {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
        let mut f = File::open(path).map_err(|e| crate::spool::failed("open()", path, &e))?;
        let mut text = Vec::new();
        f.read_to_end(&mut text).map_err(|e| crate::spool::failed("read()", path, &e))?;
        Ok((text, f))
    }

    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> {
        let mut f = File::open(path).map_err(|e| { let (code, text) = reason(&e); Unread::Open(code, text) })?;
        let mut bytes = Vec::new();
        let read = match limit { Some(n) => f.take(n).read_to_end(&mut bytes), None => f.read_to_end(&mut bytes) };
        read.map_err(|e| { let (code, text) = reason(&e); Unread::Read(code, text) })?;
        Ok(bytes)
    }

    fn is_dir(&self, path: &Path) -> Result<bool, Unread> {
        std::fs::metadata(path).map(|m| m.is_dir()).map_err(|e| { let (code, text) = reason(&e); Unread::Open(code, text) })
    }

    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> {
        let c = CString::new(pattern.as_os_str().as_bytes()).ok()?;
        unsafe {
            let mut g: libc::glob_t = std::mem::zeroed();
            let n = libc::glob(c.as_ptr(), 0, None, &mut g);
            let paths = (0..g.gl_pathc).map(|i| PathBuf::from(OsStr::from_bytes(CStr::from_ptr(*g.gl_pathv.add(i)).to_bytes()))).collect();
            libc::globfree(&mut g);
            (n == 0 || n == libc::GLOB_NOMATCH).then_some(paths)
        }
    }
}
