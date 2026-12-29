#![forbid(unsafe_code)]

mod answer;
mod h2;
mod hpack;
mod server;
mod tls;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

fn listen_port(conf: &str) -> Option<u16> {
    let rest = conf.split_once("listen 127.0.0.1:")?.1;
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
    let port = listen_port(&conf).ok_or_else(|| format!("{path}: no listen 127.0.0.1:PORT"))?;
    let config = tls::config(&conf)?;
    server::serve(config, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("port {port}: {e}"))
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
