use super::*;

pub trait LevelMethods {
    fn gzip_deflate(&self) -> (u32, u8, u8);
    #[cfg(test)]
    fn skipped_here<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped>;
    fn skipped_inherited<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped>;
}

impl<K: kind::Kind> LevelMethods for LevelOf<K> {
    fn gzip_deflate(&self) -> (u32, u8, u8) {
        (self.gzip_comp_level.max(1), if self.gzip_window == 0 { 15 } else { self.gzip_window }, if self.gzip_hash == 0 { 8 } else { self.gzip_hash })
    }

    #[cfg(test)]
    fn skipped_here<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped[self.skipped.len() - self.skipped_own..].iter().filter(move |s| s.name == name)
    }

    fn skipped_inherited<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped.iter().filter(move |s| s.name == name)
    }
}

pub trait SslToMethods {
    fn client(&self) -> Option<&Arc<rustls::ClientConfig>>;
    fn passwords(&self) -> Option<&crate::tls::Passwords>;
}

impl SslToMethods for SslTo {
    fn client(&self) -> Option<&Arc<rustls::ClientConfig>> {
        self.tls.as_ref()?.get().map(|c| &c.0)
    }

    fn passwords(&self) -> Option<&crate::tls::Passwords> {
        self.tls.as_ref()?.get()?.1.as_deref()
    }
}

pub trait ConfigMethods {
    fn environment(&self, current: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> Vec<(std::ffi::OsString, std::ffi::OsString)>;
    fn worker_cpus(&self, n: usize) -> Option<Vec<usize>>;
}

impl ConfigMethods for Config {
    fn environment(&self, current: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        let current: Vec<_> = current.into_iter().collect();
        let tz = !self.env.iter().any(|e| e == "TZ" || e.starts_with("TZ="));
        let mut out: Vec<(std::ffi::OsString, std::ffi::OsString)> = Vec::new();
        for e in self.env.iter().map(String::as_str).chain(tz.then_some("TZ")) {
            let entry = match e.split_once('=') {
                Some((name, value)) => Some((name.into(), value.into())),
                None => current.iter().find(|(k, _)| k == e).cloned(),
            };
            if let Some(entry) = entry.filter(|(k, _)| !out.iter().any(|(o, _)| o == k)) { out.push(entry) }
        }
        out
    }

    fn worker_cpus(&self, n: usize) -> Option<Vec<usize>> {
        twinx_engine::conf::worker_cpus(self.cpu_affinity.as_ref(), n)
    }
}
