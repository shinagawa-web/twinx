#![forbid(unsafe_code)]

mod date;
mod proxy;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

fn port_after(conf: &str, word: &str) -> Option<u16> {
    let rest = conf.split_once(word)?.1;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest[..end].parse().ok()
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut prefix = None;
    while let Some(arg) = args.next() {
        if arg == "-p" {
            prefix = args.next();
        }
    }
    let path = format!("{}/conf/nginx.conf", prefix.ok_or("-p PREFIX is missing")?);
    let conf = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let port = port_after(&conf, "listen 127.0.0.1:").ok_or_else(|| format!("{path}: no listen 127.0.0.1:PORT"))?;
    let upstream = port_after(&conf, "server 127.0.0.1:").ok_or_else(|| format!("{path}: no server 127.0.0.1:PORT"))?;
    let kept = port_after(&conf, "keepalive ").unwrap_or(0);
    let local = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    proxy::serve(local(port), local(upstream), kept.into()).map_err(|e| format!("port {port}: {e}"))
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
