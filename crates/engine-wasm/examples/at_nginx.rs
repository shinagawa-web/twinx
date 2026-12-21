use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use twinx_engine::nginx_version::VERSIONS;
use twinx_engine_wasm::{at_nginx, check_failed, check_json_timed, explain_failed, explain_json};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("versions") => {
            for v in VERSIONS {
                println!("{} {}", v.minor, v.tag);
            }
            ExitCode::SUCCESS
        }
        Some("check") if args.len() > 3 => {
            for path in &args[3..] {
                let Some(files) = read(path) else { return ExitCode::FAILURE };
                let Some(stem) = Path::new(path).file_stem().and_then(|s| s.to_str()) else { return ExitCode::FAILURE };
                let conf = format!("{}/{stem}/nginx.conf", args[2]);
                let Some(mtimes) = mtimes(&Path::new(path).with_extension("mtime")) else { return ExitCode::FAILURE };
                println!("{path}\t{}", at_nginx(Some(&args[1]), check_failed, || check_json_timed(&files, &conf, true, mtimes)));
            }
            ExitCode::SUCCESS
        }
        Some("explain") if args.len() > 4 => {
            let Some(files) = read(&args[3]) else { return ExitCode::FAILURE };
            for path in &args[4..] {
                let Some(request) = read(path) else { return ExitCode::FAILURE };
                println!("{path}\t{}", at_nginx(Some(&args[1]), explain_failed, || explain_json(&files, &args[2], &request)));
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: at_nginx versions | at_nginx check <minor> <cases dir> <name.json>... | at_nginx explain <minor> <nginx.conf> <files.json> <request.json>...");
            ExitCode::FAILURE
        }
    }
}

fn mtimes(path: &Path) -> Option<BTreeMap<String, i64>> {
    let Ok(text) = fs::read_to_string(path) else { return Some(BTreeMap::new()) };
    text.lines().map(|line| line.split_once('\t').and_then(|(file, secs)| Some((file.to_string(), secs.parse().ok()?)))).collect::<Option<_>>()
        .or_else(|| { eprintln!("at_nginx: {}: each line must be a path, a tab and seconds", path.display()); None })
}

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).map_err(|e| eprintln!("at_nginx: {path}: {e}")).ok()
}
