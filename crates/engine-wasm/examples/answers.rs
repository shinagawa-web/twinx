use std::io::Write;

use twinx_engine::nginx_directives::{Args, NGINX_DIRECTIVES};
use twinx_engine::twinx_directives::{MANY, TWINX_DIRECTIVES};
use twinx_engine_wasm::{check_json, quote};

const MAIN: &str = "/t/nginx.conf";

fn configurations(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some((_, rest)) = line.split_once("<<") else { continue };
        let end = rest.trim_start_matches(['\'', '"']).split(|c: char| !c.is_ascii_uppercase()).next().unwrap_or_default();
        if end.is_empty() { continue }
        found.push(lines.by_ref().take_while(|l| *l != end).map(|l| format!("{l}\n")).collect());
    }
    for (at, _) in text.match_indices("'events {") {
        let (mut conf, mut chars) = (String::new(), text[at + 1..].chars());
        while let Some(c) = chars.next().filter(|&c| c != '\'') {
            match (c, chars.clone().next()) {
                ('\\', Some(next @ ('\\' | '\''))) => { conf.push(next); chars.next(); }
                _ => conf.push(c),
            }
        }
        found.push(conf);
    }
    found.retain(|c: &String| c.contains("events"));
    found
}

fn expanded(conf: &str) -> String {
    let mut out = String::new();
    let mut parts = conf.split("%%");
    out.push_str(parts.next().unwrap_or_default());
    while let Some(name) = parts.next() {
        if name == "TESTDIR" { out.push_str("/t") }
        if let Some(port) = name.strip_prefix("PORT_") { out.push_str(port.trim_end_matches("_UDP")) }
        out.push_str(parts.next().unwrap_or_default());
    }
    out
}

fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let most = |args: Args| match args {
        Args::Counts(n) => n.iter().copied().max().map_or(0, usize::from),
        Args::Flag => 1,
        Args::OneOrMore | Args::Any => 2,
        Args::TwoOrMore => 3,
    };
    let nginx = NGINX_DIRECTIVES.iter().flat_map(|d| d.contexts.iter().map(move |c| (d.name, format!("{c:?}"), most(d.args), d.block)));
    let twinx = TWINX_DIRECTIVES.iter().flat_map(|d| d.1.iter().map(|c| (d.0, format!("{c:?}"), if d.3 == MANY { d.2 + 1 } else { d.3 }, d.4)));
    let commands: Vec<String> = nginx.chain(twinx).map(|(name, context, most, block)| format!("[{},{},{most},{block}]", quote(name), quote(&context))).collect();
    writeln!(out, "[{}]", commands.join(",")).unwrap();
    let mut paths: Vec<String> = std::env::args().skip(1).collect();
    paths.sort();
    for path in paths {
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        for conf in configurations(&text) {
            let conf = quote(&expanded(&conf));
            writeln!(out, "[{},{conf},{}]", quote(&path), check_json(&format!("{{{}:{conf}}}", quote(MAIN)), MAIN)).unwrap();
        }
    }
}
