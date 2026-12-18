use std::env;
use std::fs;
use std::process::ExitCode;

use twinx_engine::nginx_version::VERSIONS;
use twinx_engine_wasm::{at_nginx, check_json, quote};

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
                let text = match fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("at_nginx: {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let files = format!("{{\"nginx.conf\":{}}}", quote(&text));
                println!("{path}\t{}", at_nginx(Some(&args[1]), || check_json(&files, "nginx.conf")));
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: at_nginx versions | at_nginx check <minor> <nginx.conf>...");
            ExitCode::FAILURE
        }
    }
}
