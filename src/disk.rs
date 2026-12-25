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

const CONF_BUFFER: u64 = 4096;

pub fn configuration(path: &Path) -> Result<(Vec<u8>, File), String> {
    let f = File::open(path).map_err(|e| crate::spool::failed("open()", path, &e))?;
    let size = f.metadata().map_err(|e| crate::spool::failed("fstat()", path, &e))?.len();
    let text = sized(&f, size, path)?;
    Ok((text, f))
}

fn sized(from: impl Read, size: u64, path: &Path) -> Result<Vec<u8>, String> {
    let mut text = Vec::new();
    from.take(size).read_to_end(&mut text).map_err(|e| crate::spool::failed("pread()", path, &e))?;
    let got = text.len() as u64;
    if got == size { return Ok(text) }
    let last = got % CONF_BUFFER;
    let start = got - last;
    let line = 1 + text[..start as usize].iter().filter(|b| **b == b'\n').count();
    Err(format!("pread() returned only {last} bytes instead of {} in {}:{line}", CONF_BUFFER.min(size - start), twinx_engine::try_files::path_text(path)))
}

impl crate::config::Files for Disk {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { configuration(path) }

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

pub struct Configured<'a>(pub &'a Path);

impl crate::config::Files for Configured<'_> {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { Disk.read(path) }
    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> { Disk.bytes(path, limit) }
    fn mtime(&self, path: &Path) -> Option<i64> { Disk.mtime(path) }
    fn is_dir(&self, path: &Path) -> Result<bool, Unread> { Disk.is_dir(path) }
    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> { Disk.glob(pattern) }
    fn conf_prefix(&self) -> Option<&Path> { Some(self.0) }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    #[test]
    fn a_configuration_file_is_read_up_to_the_size_that_fstat_gives() {
        let dir = std::env::temp_dir().join(format!("twinx-read-sized-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        std::fs::write(&file, "events { }\n").unwrap();
        let read = |path: &Path| super::configuration(path).map(|(text, _)| text);
        assert_eq!(read(&file), Ok(b"events { }\n".to_vec()));
        assert_eq!(read(Path::new("/dev/zero")), Ok(Vec::new()));
        let included = crate::config::read("include /dev/zero;", &file, &super::Disk).unwrap();
        assert_eq!((included.directives.len(), included.read), (0, vec![("/dev/zero".into(), Vec::new())]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_shorter_than_fstat_said_is_refused_as_nginx_does() {
        let sized = |text: &[u8], size| super::sized(text, size, Path::new("/c/a"));
        assert_eq!(sized(b"a;\nb;\n", 3), Ok(b"a;\n".to_vec()));
        assert_eq!(sized(b"a;\n", 4096), Err("pread() returned only 3 bytes instead of 4096 in /c/a:1".into()));
        assert_eq!(sized(&b"a;\n\n".repeat(1025), 5000), Err("pread() returned only 4 bytes instead of 904 in /c/a:2049".into()));
    }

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
