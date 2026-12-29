use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

pub use twinx_engine::dav::*;

fn system_time(time: i64) -> SystemTime {
    if time >= 0 { SystemTime::UNIX_EPOCH + Duration::from_secs(time as u64) } else { SystemTime::UNIX_EPOCH - Duration::from_secs(time.unsigned_abs()) }
}

pub fn set_mtime(path: &Path, time: i64) -> io::Result<()> {
    fs::File::options().write(true).open(path).or_else(|_| fs::File::open(path))?.set_modified(system_time(time))
}

fn mtime(meta: &fs::Metadata) -> i64 {
    meta.mtime()
}

pub fn create_full_path(path: &Path, mode: u32) -> io::Result<()> {
    let mut built = std::path::PathBuf::new();
    let parts: Vec<_> = path.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        built.push(part);
        if built.as_os_str().len() <= 1 { continue; }
        match fs::DirBuilder::new().mode(mode).create(&built) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum Failed { Os(String, io::Error), Told(&'static str, String) }

pub fn rename(from: &Path, to: &Path, path_access: u32) -> Result<(), Failed> {
    let mut tried = fs::rename(from, to);
    if let Err(e) = &tried {
        if e.raw_os_error() == Some(libc::ENOENT) {
            create_full_path(to, dir_access(path_access)).map_err(|e| Failed::Os(format!("create full path \"{}\"", twinx_engine::try_files::path_text(&to)), e))?;
            tried = fs::rename(from, to);
        }
    }
    match tried {
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => rename_copy(from, to),
        Err(e) => Err(Failed::Os(rename_text(from, to), e)),
        Ok(()) => Ok(()),
    }
}

fn rename_text(from: &Path, to: &Path) -> String {
    format!("rename() \"{}\" to \"{}\"", twinx_engine::try_files::path_text(from), twinx_engine::try_files::path_text(to))
}

fn rename_copy(from: &Path, to: &Path) -> Result<(), Failed> {
    let beside = crate::cache::numbered(to, 1);
    let placed = copy_beside(from, &beside)
        .and_then(|()| fs::rename(&beside, to).map_err(|e| Failed::Told("crit", crate::spool::failed(&format!("rename() \"{}\" to", twinx_engine::try_files::path_text(&beside)), to, &e))));
    if placed.is_err() { let _ = fs::remove_file(&beside); }
    placed?;
    fs::remove_file(from).map_err(|e| Failed::Told("crit", crate::spool::failed("unlink()", from, &e)))
}

fn copy_beside(from: &Path, to: &Path) -> Result<(), Failed> {
    let failed = |level, call: &str, path: &Path, e: io::Error| Failed::Told(level, crate::spool::failed(call, path, &e));
    let mut src = fs::File::open(from).map_err(|e| failed("crit", "open()", from, e))?;
    let meta = src.metadata().map_err(|e| failed("alert", "fstat()", from, e))?;
    let mut dst = fs::File::options().write(true).create(true).truncate(true).mode(meta.mode() & 0o7777).open(to).map_err(|e| failed("crit", "open()", to, e))?;
    let mut left = meta.len();
    let mut buf = vec![0; left.min(65536) as usize];
    while left > 0 {
        let len = left.min(65536) as usize;
        let n = src.read(&mut buf[..len]).map_err(|e| failed("alert", "read()", from, e))?;
        if n != len { return Err(Failed::Told("alert", format!("read() has read only {n} of {left} from {}", twinx_engine::try_files::path_text(from)))) }
        let n = dst.write(&buf[..len]).map_err(|e| failed("alert", "write()", to, e))?;
        if n != len { return Err(Failed::Told("alert", format!("write() has written only {n} of {left} to {}", twinx_engine::try_files::path_text(to)))) }
        left -= n as u64;
    }
    dst.set_modified(system_time(mtime(&meta))).map_err(|e| failed("alert", "utimes()", to, e))
}

pub fn chmod(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_into_directories_it_makes() {
        let dir = std::env::temp_dir().join(format!("twinx-dav-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("c/b")).unwrap();
        fs::write(dir.join("c/b/f"), "x").unwrap();
        rename(&dir.join("c/b/f"), &dir.join("d/e/f"), 0o600).unwrap();
        assert_eq!(fs::metadata(dir.join("d/e")).unwrap().mode() & 0o777, 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }
}
