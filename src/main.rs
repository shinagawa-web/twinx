#![forbid(unsafe_code)]

mod answer;
mod file;
mod request;
mod server;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

fn listen_port(conf: &str) -> Option<u16> {
    let rest = conf.split_once("listen 127.0.0.1:")?.1;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest[..end].parse().ok()
}

fn root(conf: &str, prefix: &str) -> String {
    let named = conf.split_once(" root ").and_then(|(_, rest)| rest.split_once(';')).map_or("html", |(root, _)| root.trim());
    if named.starts_with('/') { named.to_owned() } else { format!("{prefix}/{named}") }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut prefix = None;
    while let Some(arg) = args.next() {
        if arg == "-p" {
            prefix = args.next();
        }
    }
    let prefix = prefix.ok_or("-p PREFIX is missing")?;
    let path = format!("{prefix}/conf/nginx.conf");
    let conf = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let port = listen_port(&conf).ok_or_else(|| format!("{path}: no listen 127.0.0.1:PORT"))?;
    let way = file::Way::named()?;
    server::serve(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), root(&conf, &prefix).into_bytes(), way).map_err(|e| format!("port {port}: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("twinx: {e}");
            ExitCode::FAILURE
        }
    }
}
