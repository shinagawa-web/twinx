use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub struct Disk;

impl crate::config::Files for Disk {
    fn read(&self, path: &Path) -> Result<(String, impl Sized), String> {
        let mut f = File::open(path).map_err(|e| crate::spool::failed("open()", path, &e))?;
        let mut text = String::new();
        f.read_to_string(&mut text).map_err(|e| crate::spool::failed("read()", path, &e))?;
        Ok((text, f))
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
