mod answer;
mod huffman;
mod request;
#[cfg(feature = "proto")]
mod proto;
#[cfg(not(feature = "proto"))]
mod pass;
#[cfg(feature = "drive")]
#[path = "drive.rs"]
mod runtime;
#[cfg(not(any(feature = "proto", feature = "drive")))]
mod runtime;
#[cfg(not(feature = "proto"))]
mod server;
#[cfg(feature = "proto")]
mod udp;

#[cfg(feature = "proto")]
use proto as server;

#[cfg(all(feature = "proto", feature = "drive"))]
compile_error!("choose one of the modes proto and drive");

use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

fn listen_port(conf: &str) -> Option<u16> {
    let rest = conf.split_once("listen 127.0.0.1:")?.1;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest[..end].parse().ok()
}

fn value<'a>(conf: &'a str, name: &str) -> Option<&'a str> {
    conf.split_once(&format!("{name} "))?.1.split_once(';').map(|v| v.0.trim())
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
    let cert = value(&conf, "ssl_certificate").ok_or("no ssl_certificate")?;
    let key = value(&conf, "ssl_certificate_key").ok_or("no ssl_certificate_key")?;
    server::serve(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), cert, key, format!("{prefix}/html")).map_err(|e| format!("port {port}: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("h3-trial: {e}");
            ExitCode::FAILURE
        }
    }
}
