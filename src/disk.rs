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
        f.read_to_end(&mut text).map_err(|e| crate::spool::failed("pread()", path, &e))?;
        Ok((text, f))
    }

    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> {
        let mut f = File::open(path).map_err(|e| { let (code, text) = reason(&e); Unread::Open(code, text) })?;
        let mut bytes = Vec::new();
        let read = match limit { Some(n) => f.take(n).read_to_end(&mut bytes), None => f.read_to_end(&mut bytes) };
        read.map_err(|e| { let (code, text) = reason(&e); Unread::Read(code, text) })?;
        Ok(bytes)
    }

    fn mtime(&self, path: &Path) -> Option<i64> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.mtime())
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

pub struct Prefixed(pub PathBuf);

impl crate::config::Files for Prefixed {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { Disk.read(path) }
    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> { Disk.bytes(path, limit) }
    fn mtime(&self, path: &Path) -> Option<i64> { Disk.mtime(path) }
    fn is_dir(&self, path: &Path) -> Result<bool, Unread> { Disk.is_dir(path) }
    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> { Disk.glob(pattern) }
    fn nginx_prefix(&self) -> Option<&Path> { Some(&self.0) }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    #[test]
    fn a_binary_geo_base_older_than_its_text_file_on_disk_is_stale() {
        let dir = std::env::temp_dir().join(format!("twinx-geo-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let write = |name: &str, bytes: &[u8], secs| std::fs::File::create(dir.join(name)).and_then(|mut f| { std::io::Write::write_all(&mut f, bytes)?; f.set_modified(at(secs)) }).unwrap();
        write("r.conf", b"10.0.0.0-10.0.0.255 a;\n", 1_000_000);
        let main = dir.join("main.conf");
        let text = "stream {\n geo $g {\n  ranges;\n  include r.conf;\n }\n}\n";
        let warned = |bin: &[u8], secs| { write("r.conf.bin", bin, secs); crate::config::read(text, &main, &super::Disk).unwrap().warnings };
        let bin = dir.join("r.conf.bin");
        assert_eq!(warned(b"GEORNG", 999_999), [format!("stale binary geo range base \"{}\" in {}:4", bin.display(), main.display())]);
        assert_eq!(warned(b"GEORNG", 1_000_000), [format!("incompatible binary geo range base \"{}\" in {}:4", bin.display(), main.display())]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
