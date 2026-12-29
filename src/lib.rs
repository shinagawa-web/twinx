#![forbid(unsafe_code)]

mod answer;
mod request;
mod server;
mod steps;


use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

fn listen_port(conf: &str) -> Option<u16> {
    let rest = conf.split_once("listen 127.0.0.1:")?.1;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest[..end].parse().ok()
}

fn run(step: u8) -> Result<(), String> {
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
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let served = match step {
        0 => server::serve(addr),
        1 => steps::serve::<1>(addr),
        2 => steps::serve::<2>(addr),
        3 => steps::serve::<3>(addr),
        4 => steps::serve::<4>(addr),
        _ => steps::serve::<5>(addr),
    };
    served.map_err(|e| format!("port {port}: {e}"))
}

pub fn start(step: u8) -> ExitCode {
    match run(step) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("twinx: {e}");
            ExitCode::FAILURE
        }
    }
}
