use core::net::IpAddr;
use std::time::Duration;

use super::*;
use crate::tls_names::protocols;
use crate::upstream::{Addr, Balance, Keepalive};
use crate::vars::{Escape, Part};
use twinx_engine::check::{DATA_BLOCKS, defined_variable};
use twinx_engine::conf::access::real_ip_from;
use twinx_engine::conf::analysis::regex_sample;
use twinx_engine::conf::log::log_cache_params;
use twinx_engine::conf::main::{account, default_user};
use twinx_engine::conf::ssl::ssl_to;
use twinx_engine::conf::stream::stream_upstream_addrs;
use twinx_engine::conf::upstream::peer;
use twinx_engine::directive_checks::nginx_has;
use twinx_engine::hash::{HashKeys, hash_init};
use twinx_engine::listen::{listen, listen_ports};
use twinx_engine::units::offset;

mod access;
mod analysis;
mod arguments;
mod backends;
mod build;
mod cache;
mod checks;
mod http;
mod journal;
mod listen;
mod location;
mod log;
mod mail;
mod main;
mod notes;
mod odd_arguments;
mod proxy;
mod rewrite;
mod ssl;
mod stream;
mod upstream;

fn parse(text: &str, file: &Path) -> Result<Vec<Directive>, String> {
    crate::config::parse(text, file, &crate::disk::Disk)
}

fn return_code(level: &Level) -> u16 {
    level.script.iter().find_map(|s| if let Op::Return(code, ..) = s { Some(*code) } else { None }).unwrap()
}

fn build_text(text: &str) -> Result<Config, String> {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events = if text.contains("events") { "" } else { "events { } " };
    build(&parse(&format!("{events}{text}"), Path::new("t.conf")).unwrap(), &dir)
}

type Answer = (Result<Checked, Refused>, Vec<crate::config::Note>);

fn replays_as(checked: &Answer, main: &[Directive], read: Result<Read, Refused>, mut replayed: Vec<crate::config::Note>) -> bool {
    let unprovided = Default::default();
    let built = read.and_then(|read| build_read(read, &unprovided));
    note_unprovided(main, std::mem::take(&mut *unprovided.lock().unwrap()), &mut replayed);
    let built = built.map(|c| Checked { ignored: c.ignored, warnings: c.warnings, conflicts: c.conflicts, advice: c.advice, stopped: checked.0.as_ref().map_or_else(|_| Vec::new(), |c| c.stopped.clone()) });
    let accepted = built.is_ok();
    assert_eq!(*checked, (built, replayed));
    accepted
}

pub(super) fn checks_as_it_replays(main: &[Directive], prefix: &Path, host: &dyn Host, notes: Vec<crate::config::Note>) -> bool {
    let mut replayed = notes.clone();
    let read = read(main, prefix, host, Some(&mut replayed));
    replays_as(&check(main, prefix, host, notes), main, read, replayed)
}

fn refuse_text(text: &str) -> Refused {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events = if text.contains("events") { "" } else { "events { } " };
    build_refusing(&parse(&format!("{events}{text}"), Path::new("t.conf")).unwrap(), &dir, &crate::host::Os).unwrap_err()
}

struct Accounts(bool);

impl Host for Accounts {
    fn root(&self) -> bool { self.0 }
    fn open_files(&self) -> Option<u64> { crate::host::Os.open_files() }
    fn cpus(&self) -> usize { crate::host::Os.cpus() }
    fn page_size(&self) -> u64 { crate::host::Os.page_size() }
    fn cacheline(&self) -> u64 { crate::host::Os.cacheline() }
    fn hostname(&self) -> Option<String> { crate::host::Os.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> {
        match name { "nobody" => Ok(65534), _ => Err(std::io::Error::from_raw_os_error(0)) }
    }
    fn group(&self, name: &str) -> std::io::Result<u32> {
        match name { "nobody" => Ok(65534), _ => Err(std::io::Error::from_raw_os_error(0)) }
    }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { crate::host::Os.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { crate::host::Os.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { crate::host::Os.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { crate::host::Os.files() }
}

fn built_as(text: &str, host: &dyn Host) -> Result<Config, String> {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    build_with(&parse(&format!("events {{ }} {text}"), Path::new("t.conf")).unwrap(), &dir, host)
}

fn analyzed_as(text: &str, host: &dyn Host) -> (Result<Config, String>, Vec<crate::config::Note>) {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    analyzed_in_as(&format!("events {{ }} {text}"), Path::new("t.conf"), &dir, host)
}

fn analyzed_in(text: &str, file: &Path, dir: &Path) -> (Result<Config, String>, Vec<crate::config::Note>) {
    analyzed_in_as(text, file, dir, &crate::host::Os)
}

fn analyzed_in_as(text: &str, file: &Path, dir: &Path, host: &dyn Host) -> (Result<Config, String>, Vec<crate::config::Note>) {
    let mut notes = crate::config::Notes::taking();
    let main = match crate::config::read_noting(text, file, file.parent().unwrap_or(Path::new("")), &crate::disk::Disk, &mut notes) {
        Ok(p) => p.directives,
        Err(e) => return (Err(e), notes.into_vec()),
    };
    let notes = notes.into_vec();
    checks_as_it_replays(&main, dir, host, notes.clone());
    let (built, notes) = analyze(&main, dir, host, notes);
    (built.map_err(|r| r.error), notes)
}

fn analyzed_text(text: &str) -> (Result<Config, String>, Vec<crate::config::Note>) {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events = if text.contains("events") { "" } else { "events { } " };
    analyzed_in(&format!("{events}{text}"), Path::new("t.conf"), &dir)
}

fn analyzed(text: &str) -> (Result<Config, String>, Vec<String>) {
    let (built, notes) = analyzed_text(text);
    (built, notes.iter().map(|n| n.to_string()).collect())
}

fn analysis_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const DATA_BLOCK_CONFS: [(&str, &str); 5] = [
    ("types", "types {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
    ("map", "map $uri $data_map {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
    ("geo", "geo $data_geo {\ndefault gzip_proxied;\n10.0.0.0/8 proxy_pass;\n192.168.0.0/16 more_set_headers;\n172.16.0.0/12 content_by_lua_block;\n}"),
    ("split_clients", "split_clients $remote_addr $data_split {\n10% gzip_proxied;\n20% proxy_pass;\n30% more_set_headers;\n* content_by_lua_block;\n}"),
    ("charset_map", "charset_map koi8-r windows-1251 {\nC0 FE;\nC1 E0;\nA4 A4;\n}"),
];
