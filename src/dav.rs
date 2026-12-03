use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

pub const METHODS: &[(&str, u8)] = &[("PUT", 1), ("DELETE", 2), ("MKCOL", 4), ("COPY", 8), ("MOVE", 16)];

pub fn method(name: &str) -> Option<u8> {
    METHODS.iter().find(|m| m.0 == name).map(|m| m.1)
}

pub fn dir_access(access: u32) -> u32 {
    access | (access & 0o444) >> 2
}

pub fn access(args: &[String]) -> Result<u32, String> {
    let (mut access, mut user) = (0, 0o600);
    for a in args {
        let (shift, right) = if let Some(r) = a.strip_prefix("user:") { user = 0; (6, r) }
            else if let Some(r) = a.strip_prefix("group:") { (3, r) }
            else if let Some(r) = a.strip_prefix("all:") { (0, r) }
            else { return Err(format!("invalid value \"{a}\"")) };
        access |= match right { "rw" => 6, "r" => 4, _ => return Err(format!("invalid value \"{a}\"")) } << shift;
    }
    Ok(access | user)
}

pub fn status(e: &io::Error, missing: u16) -> (u16, &'static str) {
    match e.raw_os_error().unwrap_or(0) {
        libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG => (missing, "error"),
        libc::EACCES | libc::EPERM => (403, "error"),
        libc::EEXIST => (405, "error"),
        libc::ENOSPC => (507, "crit"),
        _ => (500, "crit"),
    }
}

pub fn set_mtime(path: &Path, time: i64) -> io::Result<()> {
    let at = if time >= 0 { SystemTime::UNIX_EPOCH + Duration::from_secs(time as u64) } else { SystemTime::UNIX_EPOCH - Duration::from_secs(time.unsigned_abs()) };
    fs::File::options().write(true).open(path).or_else(|_| fs::File::open(path))?.set_modified(at)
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

pub fn rename(from: &Path, to: &Path, path_access: u32, create: bool) -> Result<(), (String, io::Error)> {
    let mut tried = fs::rename(from, to);
    if let Err(e) = &tried {
        if e.raw_os_error() == Some(libc::ENOENT) && create {
            create_full_path(to, dir_access(path_access)).map_err(|e| (format!("create full path \"{}\"", to.display()), e))?;
            tried = fs::rename(from, to);
        }
    }
    match tried {
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let meta = fs::metadata(from).map_err(|e| (format!("stat() \"{}\"", from.display()), e))?;
            copy_file(from, to, meta.mode() & 0o7777, mtime(&meta))?;
            fs::remove_file(from).map_err(|e| (format!("unlink() \"{}\"", from.display()), e))
        }
        Err(e) => Err((format!("rename() \"{}\" to \"{}\"", from.display(), to.display()), e)),
        Ok(()) => Ok(()),
    }
}

pub fn copy_file(from: &Path, to: &Path, mode: u32, time: i64) -> Result<(), (String, io::Error)> {
    let mut src = fs::File::open(from).map_err(|e| (format!("open() \"{}\"", from.display()), e))?;
    let mut dst = fs::File::options().write(true).create(true).truncate(true).mode(mode).open(to).map_err(|e| (format!("open() \"{}\"", to.display()), e))?;
    io::copy(&mut src, &mut dst).map_err(|e| (format!("write() \"{}\"", to.display()), e))?;
    let _ = dst.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(time.max(0) as u64));
    Ok(())
}

pub fn delete_tree(dir: &Path, log: &mut dyn FnMut(String, io::Error)) -> io::Result<()> {
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let done = if is_dir { delete_tree(&path, log) } else { fs::remove_file(&path) };
        if let Err(e) = done { log(format!("{}() \"{}\"", if is_dir { "rmdir" } else { "unlink" }, path.display()), e); }
    }
    fs::remove_dir(dir)
}

pub fn copy_tree(from: &Path, to: &Path, log: &mut dyn FnMut(String, io::Error)) -> io::Result<()> {
    for entry in fs::read_dir(from)?.flatten() {
        let (path, target) = (entry.path(), to.join(entry.file_name()));
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() {
            if let Err(e) = fs::DirBuilder::new().mode(dir_access(meta.mode() & 0o7777)).create(&target) { log(format!("mkdir() \"{}\"", target.display()), e); }
            copy_tree(&path, &target, log)?;
            if let Err(e) = set_mtime(&target, mtime(&meta)) { log(format!("utimes() \"{}\"", target.display()), e); }
        } else if meta.is_file() {
            if let Err((what, e)) = copy_file(&path, &target, meta.mode() & 0o7777, mtime(&meta)) { log(what, e); }
        }
    }
    Ok(())
}

pub fn chmod(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_access() {
        let a = |s: &[&str]| access(&s.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["user:rw", "group:r", "all:r"]), Ok(0o644));
        assert_eq!(a(&["group:rw"]), Ok(0o660));
        assert_eq!(a(&["user:r"]), Ok(0o400));
        assert!(a(&["user:x"]).is_err() && a(&["other:r"]).is_err());
        assert_eq!((dir_access(0o600), dir_access(0o644)), (0o700, 0o755));
    }

    #[test]
    fn copies_deletes_and_renames_trees() {
        let dir = std::env::temp_dir().join(format!("twinx-dav-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/f"), "x").unwrap();
        fs::create_dir(dir.join("c")).unwrap();
        let mut nothing = |what: String, e: io::Error| panic!("{what}: {e}");
        copy_tree(&dir.join("a"), &dir.join("c"), &mut nothing).unwrap();
        assert_eq!(fs::read_to_string(dir.join("c/b/f")).unwrap(), "x");
        delete_tree(&dir.join("a"), &mut nothing).unwrap();
        assert!(!dir.join("a").exists());
        assert!(rename(&dir.join("c/b/f"), &dir.join("d/e/f"), 0o600, false).is_err());
        rename(&dir.join("c/b/f"), &dir.join("d/e/f"), 0o600, true).unwrap();
        assert_eq!(fs::metadata(dir.join("d/e")).unwrap().mode() & 0o777, 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }
}
