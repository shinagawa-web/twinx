use core::net::{IpAddr, SocketAddr};

pub const ADDRESS_SPACE: u64 = 1 << 47;

pub fn sized_only(size: u64) -> Result<Box<dyn core::any::Any>, String> {
    if size < ADDRESS_SPACE { return Ok(Box::new(())) }
    Err(format!("mmap(MAP_ANON|MAP_SHARED, {size}) failed (Cannot allocate memory (os error 12))"))
}

pub trait Host {
    fn asks_system(&self) -> bool { true }
    fn accounts(&self) -> bool { self.asks_system() }
    fn only_checks(&self) -> bool { false }
    fn open_files(&self) -> Option<u64> { None }
    fn control_api(&self) -> bool { false }
    fn bpf(&self) -> bool { true }
    fn taken(&self) -> &[u16] { &[] }
    fn unresolved(&self) -> &[String] { &[] }
    fn cannot_open(&self, _: &std::path::Path) -> Option<(i32, &'static str)> { None }
    fn cannot_open_default(&self, _: &std::path::Path) -> Option<(i32, &'static str)> { None }
    fn default_access_log(&self) -> &str { crate::conf::log::DEFAULT_ACCESS_LOG }
    fn dangles(&self, _: &std::path::Path, _made: &[&std::path::Path]) -> bool { false }
    fn root(&self) -> bool;
    fn cpus(&self) -> usize;
    fn page_size(&self) -> u64;
    fn cacheline(&self) -> u64;
    fn hostname(&self) -> Option<String>;
    fn user(&self, name: &str) -> std::io::Result<u32>;
    fn group(&self, name: &str) -> std::io::Result<u32>;
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
    fn addrinfo(&self, name: &str) -> Vec<IpAddr>;
    fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String>;
    fn files(&self) -> &dyn crate::config::Files;
}
