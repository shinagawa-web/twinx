use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use twinx_engine::nginx_version::VERSIONS;
use twinx_engine_wasm::{at_nginx, check_failed, check_json_hosted, explain_failed, explain_json_hosted, Machine};

const CONTAINER: &str = "bpf=no";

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
            let (machine, args) = match args.get(1).and_then(|a| a.strip_prefix("--host=")) {
                Some(given) => match Machine::parse(&format!("{CONTAINER},{given}")) {
                    Ok(m) => (m, [&args[..1], &args[2..]].concat()),
                    Err(e) => { eprintln!("at_nginx: {e}"); return ExitCode::FAILURE }
                },
                None => (Machine { bpf: false, ..Machine::default() }, args.clone()),
            };
            if args.len() < 4 { eprintln!("at_nginx: check needs a minor, a cases dir and a file"); return ExitCode::FAILURE }
            for path in &args[3..] {
                let Some(files) = read(path) else { return ExitCode::FAILURE };
                let Some(stem) = Path::new(path).file_stem().and_then(|s| s.to_str()) else { return ExitCode::FAILURE };
                let conf = format!("{}/{stem}/nginx.conf", args[2]);
                let Some(mtimes) = mtimes(&Path::new(path).with_extension("mtime")) else { return ExitCode::FAILURE };
                let Some(controlled) = controlled(&Path::new(path).with_extension(format!("{}.args", args[1]))) else { return ExitCode::FAILURE };
                let globals = fs::read_to_string(Path::new(path).with_extension("globals")).unwrap_or_default();
                let Some(taken) = taken(&Path::new(path).with_extension("taken")) else { return ExitCode::FAILURE };
                let unresolved = fs::read_to_string(Path::new(path).with_extension("unresolved")).unwrap_or_default().lines().map(String::from).collect();
                let missing_dirs = fs::read_to_string(Path::new(path).with_extension("missing_dirs")).unwrap_or_default().lines().map(String::from).collect();
                let hostname = fs::read_to_string(Path::new(path).with_extension("hostname")).ok();
                let machine = Machine { control_api: machine.control_api || controlled, taken, unresolved, missing_dirs, hostname, globals, ..machine.clone() };
                println!("{path}\t{}", at_nginx(Some(&args[1]), check_failed, || check_json_hosted(&files, &conf, true, mtimes, machine)));
            }
            ExitCode::SUCCESS
        }
        Some("explain") if args.len() > 4 => {
            let Some(files) = read(&args[3]) else { return ExitCode::FAILURE };
            let Some(mtimes) = mtimes(&Path::new(&args[3]).with_extension("mtime")) else { return ExitCode::FAILURE };
            let hostname = fs::read_to_string(Path::new(&args[3]).with_extension("hostname")).ok();
            for path in &args[4..] {
                let Some(request) = read(path) else { return ExitCode::FAILURE };
                println!("{path}\t{}", at_nginx(Some(&args[1]), explain_failed, || explain_json_hosted(&files, &args[2], &request, mtimes.clone(), hostname.clone())));
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: at_nginx versions | at_nginx check [--host=open_files=N,cpus=N,root=yes|no,arch=NAME,control_api=yes|no,bpf=yes|no] <minor> <cases dir> <name.json>... | at_nginx explain <minor> <nginx.conf> <files.json> <request.json>...");
            ExitCode::FAILURE
        }
    }
}

fn mtimes(path: &Path) -> Option<BTreeMap<String, i64>> {
    let Ok(text) = fs::read_to_string(path) else { return Some(BTreeMap::new()) };
    text.lines().map(|line| line.split_once('\t').and_then(|(file, secs)| Some((file.to_string(), secs.parse().ok()?)))).collect::<Option<_>>()
        .or_else(|| { eprintln!("at_nginx: {}: each line must be a path, a tab and seconds", path.display()); None })
}

fn taken(path: &Path) -> Option<Vec<u16>> {
    let Ok(text) = fs::read_to_string(path) else { return Some(Vec::new()) };
    text.lines().map(|line| line.parse().ok()).collect::<Option<_>>()
        .or_else(|| { eprintln!("at_nginx: {}: each line must be a port", path.display()); None })
}

fn controlled(path: &Path) -> Option<bool> {
    let Ok(text) = fs::read_to_string(path) else { return Some(false) };
    let args: Vec<&str> = text.lines().collect();
    if matches!(args[..], ["-l", _]) { return Some(true) }
    eprintln!("at_nginx: {}: only -l and its address are read", path.display());
    None
}

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).map_err(|e| eprintln!("at_nginx: {path}: {e}")).ok()
}
