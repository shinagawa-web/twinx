//! The tests of the configuration, one file per area.

use super::*;
use crate::config::parse;

mod access;
mod analysis;
mod backends;
mod cache;
mod checks;
mod http;
mod listen;
mod location;
mod log;
mod mail;
mod main;
mod proxy;
mod rewrite;
mod ssl;
mod stream;
mod upstream;

fn return_code(level: &Level) -> u16 {
    level.script.iter().find_map(|s| if let Op::Return(code, ..) = s { Some(*code) } else { None }).unwrap()
}

fn build_text(text: &str) -> Result<Config, String> {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events = if text.contains("events") { "" } else { "events { } " };
    build(&parse(&format!("{events}{text}"), Path::new("t.conf")).unwrap(), &dir)
}

fn analyzed(text: &str) -> (Result<Config, String>, Vec<String>) {
    let (built, notes) = crate::config::analysis(|| build_text(text));
    (built, notes.iter().map(|n| n.to_string()).collect())
}

fn analysis_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The data blocks of the checks below, each with entries that look like directives, then a
/// location after it. nginx 1.30.6 `nginx -t` accepts each. charset_map takes only hex codes.
const DATA_BLOCK_CONFS: [(&str, &str); 5] = [
    ("types", "types {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
    ("map", "map $uri $data_map {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
    ("geo", "geo $data_geo {\ndefault gzip_proxied;\n10.0.0.0/8 proxy_pass;\n192.168.0.0/16 more_set_headers;\n172.16.0.0/12 content_by_lua_block;\n}"),
    ("split_clients", "split_clients $remote_addr $data_split {\n10% gzip_proxied;\n20% proxy_pass;\n30% more_set_headers;\n* content_by_lua_block;\n}"),
    ("charset_map", "charset_map koi8-r windows-1251 {\nC0 FE;\nC1 E0;\nA4 A4;\n}"),
];
