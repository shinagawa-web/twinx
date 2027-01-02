use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::*;

const MOST: usize = 128;
const SETTLED: i64 = 2;
const IDLE: Duration = Duration::from_secs(10);
const LOCAL: &[u32] = &[0xef53, 0x5846_5342, 0x9123_683e, 0x0102_1994, 0x794c_7630, 0xf2f5_2010, 0x2fc1_2fc1];

thread_local! { static KEPT: RefCell<Kept> = RefCell::new(Kept::new(rustix::process::getrlimit(rustix::process::Resource::Nofile).current.unwrap_or(u64::MAX))) }

struct Kept { files: HashMap<PathBuf, Entry>, most: usize, half: u64, tick: u64, swept: u64, sweeping: bool }

struct Entry { file: Arc<File>, state: State, used: u64 }

type State = (u64, u64, u32, u32, u32, i64, i64);

fn state(m: &Metadata) -> State {
    (m.dev(), m.ino(), m.mode(), m.uid(), m.gid(), m.ctime(), m.ctime_nsec())
}

fn local(file: &File) -> bool {
    rustix::fs::fstatfs(file).is_ok_and(|on| LOCAL.contains(&(on.f_type as u32)))
}

impl Kept {
    fn new(limit: u64) -> Kept {
        Kept { files: HashMap::new(), most: (limit / 16).min(MOST as u64) as usize, half: limit / 2, tick: 0, swept: 0, sweeping: false }
    }

    fn get(&mut self, path: &Path) -> Option<(Arc<File>, Metadata)> {
        let entry = self.files.get_mut(path)?;
        match std::fs::metadata(path) {
            Ok(meta) if state(&meta) == entry.state => {
                self.tick += 1;
                entry.used = self.tick;
                Some((entry.file.clone(), meta))
            }
            _ => { self.files.remove(path); None }
        }
    }

    fn keep(&mut self, path: &Path, file: &Arc<File>, meta: &Metadata, now: i64) {
        if self.most == 0 || !meta.is_file() || now.saturating_sub(meta.ctime()) < SETTLED || file.as_raw_fd() as u64 >= self.half || !local(file) { return }
        if self.files.len() >= self.most && let Some(oldest) = self.files.iter().min_by_key(|(_, e)| e.used).map(|(p, _)| p.clone()) { self.files.remove(&oldest); }
        self.tick += 1;
        self.files.insert(path.into(), Entry { file: file.clone(), state: state(meta), used: self.tick });
    }

    fn sweep(&mut self) -> bool {
        self.files.retain(|_, e| e.used > self.swept);
        self.swept = self.tick;
        self.sweeping = !self.files.is_empty();
        self.sweeping
    }
}

async fn sweeping() {
    loop {
        tokio::time::sleep(IDLE).await;
        if !KEPT.with_borrow_mut(Kept::sweep) { return }
    }
}

pub(super) fn open(path: &Path, fits: impl Fn(u64) -> bool, tested: bool) -> std::io::Result<(Arc<File>, Metadata)> {
    if let Some(got) = KEPT.with_borrow_mut(|kept| kept.get(path)) { return Ok(got) }
    if tested {
        let meta = std::fs::metadata(path)?;
        if meta.is_file() && !fits(meta.len()) { return Err(std::io::ErrorKind::Other.into()) }
    }
    let (file, meta) = nonblocking(path, None)?;
    let file = Arc::new(file);
    if fits(meta.len()) {
        let begin = KEPT.with_borrow_mut(|kept| {
            kept.keep(path, &file, &meta, crate::clock::seconds());
            !kept.files.is_empty() && !std::mem::replace(&mut kept.sweeping, !kept.files.is_empty())
        });
        if begin { crate::clock::spawn_local(sweeping()); }
    }
    Ok((file, meta))
}

pub(super) fn gave_way(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) && KEPT.with_borrow_mut(|kept| !std::mem::take(&mut kept.files).is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileExt, PermissionsExt, symlink};

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("twinx-kept-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("d")).unwrap();
        d
    }

    fn put(kept: &mut Kept, path: &Path) -> Arc<File> {
        let (file, meta) = nonblocking(path, None).unwrap();
        let file = Arc::new(file);
        kept.keep(path, &file, &meta, meta.ctime() + SETTLED);
        file
    }

    #[test]
    fn a_file_is_kept_until_anything_about_it_changes() {
        let d = dir("changes");
        let path = d.join("d/f");
        let changes: [(&str, &dyn Fn()); 9] = [
            ("written in place", &|| File::options().write(true).open(&path).unwrap().write_all_at(b"X", 0).unwrap()),
            ("truncated", &|| File::options().write(true).open(&path).unwrap().set_len(1).unwrap()),
            ("replaced", &|| { std::fs::write(d.join("new"), "body").unwrap(); std::fs::rename(d.join("new"), &path).unwrap() }),
            ("deleted", &|| std::fs::remove_file(&path).unwrap()),
            ("unreadable", &|| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0)).unwrap()),
            ("a directory", &|| { std::fs::remove_file(&path).unwrap(); std::fs::create_dir(&path).unwrap() }),
            ("a symlink", &|| { std::fs::write(d.join("to"), "body").unwrap(); std::fs::remove_file(&path).unwrap(); symlink(d.join("to"), &path).unwrap() }),
            ("its directory renamed", &|| std::fs::rename(d.join("d"), d.join("e")).unwrap()),
            ("another directory in place", &|| { std::fs::rename(d.join("d"), d.join("e")).unwrap(); std::fs::create_dir(d.join("d")).unwrap(); std::fs::write(&path, "body").unwrap() }),
        ];
        for (name, change) in changes {
            for old in ["d", "e"] { let _ = std::fs::remove_dir_all(d.join(old)); }
            std::fs::create_dir(d.join("d")).unwrap();
            std::fs::write(&path, "body").unwrap();
            let mut kept = Kept::new(1024);
            let first = put(&mut kept, &path);
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(kept.get(&path).unwrap().0.as_raw_fd(), first.as_raw_fd(), "{name}");
            change();
            assert!(kept.get(&path).is_none() && kept.files.is_empty(), "{name}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_settled_regular_files_are_kept_and_only_while_there_is_room() {
        let d = dir("room");
        let paths: Vec<_> = (0..4).map(|n| { let p = d.join(n.to_string()); std::fs::write(&p, "x").unwrap(); p }).collect();
        let (file, meta) = nonblocking(&paths[0], None).unwrap();
        let file = Arc::new(file);
        let mut kept = Kept::new(1 << 20);
        kept.keep(&paths[0], &file, &meta, meta.ctime() + SETTLED - 1);
        kept.keep(&paths[0], &file, &meta, meta.ctime() - 9);
        put(&mut kept, &d);
        let proc = Path::new("/proc/self/status");
        let (status, about) = nonblocking(proc, None).unwrap();
        kept.keep(proc, &Arc::new(status), &about, i64::MAX);
        assert!(kept.files.is_empty());
        for limit in [15, 2 * file.as_raw_fd() as u64] {
            let mut kept = Kept::new(limit);
            kept.keep(&paths[0], &file, &meta, meta.ctime() + SETTLED);
            assert!(kept.files.is_empty(), "{limit}");
        }
        assert_eq!(Kept::new(u64::MAX).most, MOST);
        kept.most = 2;
        for n in [0, 1] { put(&mut kept, &paths[n]); }
        assert!(kept.get(&paths[0]).is_some());
        put(&mut kept, &paths[2]);
        assert!(kept.files.len() == 2 && kept.files.contains_key(&paths[0]) && kept.files.contains_key(&paths[2]));
        assert!(kept.sweep());
        assert!(kept.get(&paths[2]).is_some());
        assert!(kept.sweep());
        assert_eq!(kept.files.keys().collect::<Vec<_>>(), [&paths[2]]);
        assert!(!kept.sweep());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn kept_files_give_way_when_no_more_can_be_opened() {
        let d = dir("way");
        let path = d.join("f");
        std::fs::write(&path, "x").unwrap();
        let of = std::io::Error::from_raw_os_error;
        assert!(!gave_way(&of(libc::EMFILE)));
        KEPT.with_borrow_mut(|kept| { *kept = Kept::new(1 << 20); put(kept, &path); });
        assert!(!gave_way(&of(libc::ENOENT)));
        assert!(gave_way(&of(libc::EMFILE)));
        assert!(KEPT.with_borrow(|kept| kept.files.is_empty()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_short_path_answers_from_a_kept_file_and_sees_each_change() {
        let _busy = super::super::tests::serving_on();
        let d = dir("short");
        let path = d.join("f");
        std::fs::write(&path, "body").unwrap();
        let conf = format!("events {{ }} http {{ access_log off; server {{ listen 80; root {}; location / {{ }} }} }}", d.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&conf, Path::new("t"), &crate::disk::Disk).unwrap(), &d).unwrap());
        let address: SocketAddr = "0.0.0.0:80".parse().unwrap();
        crate::stream::block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let server = listener.accept().await.unwrap().0;
            let _task = crate::clock::spawn_local(serving(config, server.into(), false, (address, address, (address, 0)), Busy::new()));
            let mut ask = async |body: &str| {
                client.write_all(b"GET /f HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(format!("\r\n\r\n{body}").as_bytes()) { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
            };
            let kept = || KEPT.with_borrow(|kept| kept.files.contains_key(&path));
            let begun = Instant::now();
            while !kept() {
                assert!(begun.elapsed() < Duration::from_secs(10));
                ask("body").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            ask("body").await;
            std::fs::write(&path, "other").unwrap();
            ask("other").await;
            assert!(!kept());
        });
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_large_file_is_kept_for_a_small_range_and_each_change_is_seen() {
        let _busy = super::super::tests::serving_on();
        let d = dir("range");
        let path = d.join("f");
        std::fs::write(&path, vec![b'a'; 1 << 20]).unwrap();
        let conf = format!("events {{ }} http {{ access_log off; server {{ listen 80; root {}; location / {{ }} }} }}", d.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&conf, Path::new("t"), &crate::disk::Disk).unwrap(), &d).unwrap());
        let address: SocketAddr = "0.0.0.0:80".parse().unwrap();
        crate::stream::block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let server = listener.accept().await.unwrap().0;
            let _task = crate::clock::spawn_local(serving(config, server.into(), false, (address, address, (address, 0)), Busy::new()));
            let mut ask = async |range: &str, end: &str| {
                client.write_all(format!("GET /f HTTP/1.1\r\nHost: a\r\n{range}\r\n").as_bytes()).await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(end.as_bytes()) { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
            };
            let kept = || KEPT.with_borrow(|kept| kept.files.contains_key(&path));
            let (small, large) = ("Range: bytes=7-9\r\n", "Range: bytes=7-99999\r\n");
            let begun = Instant::now();
            while !kept() {
                assert!(begun.elapsed() < Duration::from_secs(10));
                ask(small, "/1048576\r\n\r\naaa").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            ask(small, "/1048576\r\n\r\naaa").await;
            KEPT.with_borrow_mut(|kept| kept.files.clear());
            ask(large, &format!("/1048576\r\n\r\n{}", "a".repeat(99993))).await;
            ask("", &format!("\r\n\r\n{}", "a".repeat(1 << 20))).await;
            assert!(!kept());
            ask(small, "/1048576\r\n\r\naaa").await;
            assert!(kept());
            std::fs::write(d.join("new"), vec![b'b'; 1 << 19]).unwrap();
            std::fs::rename(d.join("new"), &path).unwrap();
            ask(small, "/524288\r\n\r\nbbb").await;
            assert!(!kept());
            while !kept() {
                assert!(begun.elapsed() < Duration::from_secs(20));
                ask(small, "/524288\r\n\r\nbbb").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            std::fs::remove_file(&path).unwrap();
            ask(small, "</html>\r\n").await;
            assert!(!kept());
        });
        std::fs::remove_dir_all(&d).unwrap();
    }
}
