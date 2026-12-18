use std::env;
use std::fs;
use std::process::ExitCode;

use twinx_engine::nginx_version::VERSIONS;
use twinx_engine_wasm::{at_nginx, check_failed, check_json_with, explain_failed, explain_json};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("versions") => {
            for v in VERSIONS {
                println!("{} {}", v.minor, v.tag);
            }
            ExitCode::SUCCESS
        }
        Some("check") if args.len() > 2 => {
            for path in &args[2..] {
                let Some(files) = read(path) else { return ExitCode::FAILURE };
                println!("{path}\t{}", at_nginx(Some(&args[1]), check_failed, || check_json_with(&files, "nginx.conf", true)));
            }
            ExitCode::SUCCESS
        }
        Some("explain") if args.len() > 3 => {
            let Some(files) = read(&args[2]) else { return ExitCode::FAILURE };
            for path in &args[3..] {
                let Some(request) = read(path) else { return ExitCode::FAILURE };
                println!("{path}\t{}", at_nginx(Some(&args[1]), explain_failed, || explain_json(&files, "nginx.conf", &request)));
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: at_nginx versions | at_nginx check <minor> <files.json>... | at_nginx explain <minor> <files.json> <request.json>...");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).map_err(|e| eprintln!("at_nginx: {path}: {e}")).ok()
}
