use std::io::Write;

use twinx_engine::nginx_directives::{Args, NGINX_DIRECTIVES};
use twinx_engine::twinx_directives::{MANY, TWINX_DIRECTIVES};
use twinx_engine_wasm::{check_json, explain_json, quote};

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

fn requests(conf: &str) -> Vec<String> {
    let words: Vec<&str> = conf.split_whitespace().collect();
    let after = |name: &str| words.windows(2).filter(|w| w[0] == name).map(|w| w[1].trim_end_matches(';')).collect::<Vec<_>>();
    let ports: Vec<u16> = after("listen").iter().filter_map(|l| l.rsplit(':').next()?.parse().ok()).collect();
    let names = after("server_name");
    let paths: Vec<&str> = words.iter().enumerate().filter(|(_, w)| **w == "location").filter_map(|(i, _)| words[i + 1..].iter().take(2).find(|w| w.starts_with('/')).copied()).collect();
    let (first, last) = (ports.first().copied().unwrap_or(8080), ports.last().copied().unwrap_or(8080));
    let ask = |host: &str, port: u16, method: &str, path: &str| format!("{{\"scheme\":\"http\",\"host\":{},\"port\":{port},\"method\":{},\"path\":{}}}", quote(host), quote(method), quote(path));
    vec![
        ask("localhost", first, "GET", "/"),
        ask("127.0.0.1", last, "GET", "/a//b/../x.php?a=%20"),
        ask(names.first().unwrap_or(&"example.com"), first, "GET", paths.first().unwrap_or(&"/index.html")),
        ask(names.last().unwrap_or(&"www.example.com"), last, "POST", &format!("{}x", paths.last().unwrap_or(&"/%61"))),
        ask("a.example", first, "GET", paths.get(paths.len() / 2).map_or("/a", |p| p.trim_end_matches('/'))),
    ]
}

const PATTERNS: [&str; 16] = ["(", "[", "a{2,1}", "\\p{Greek}", "\\p{Nope}", "(?<a>x)(?<a>y)", "(?=x)", "(?!x)y", "x++", "\\1", "*a", "(?i)\u{e9}", "\\w{100}", "(\\w{1000}){1000}", "^/(?<id>\\d+)$", "[[:alpha:]&&[^a]]"];

const PLACES: [&str; 6] = [
    "http { server { location ~ \"@\" { } } }",
    "http { server { server_name \"~@\"; } }",
    "http { map $uri $m { \"~*@\" 1; } }",
    "http { server { rewrite \"@\" /b; } }",
    "http { server { if ($uri ~ \"@\") { return 403; } } }",
    "stream { server { listen 127.0.0.1:9000; server_name \"~@\"; return x; } }",
];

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
    let mut answer = |from: &str, text: &str| {
        let conf = quote(text);
        let files = format!("{{{}:{conf}}}", quote(MAIN));
        let explained: Vec<String> = requests(text).iter().map(|r| format!("[{r},{}]", explain_json(&files, MAIN, r))).collect();
        writeln!(out, "[{},{conf},{},[{}]]", quote(from), check_json(&files, MAIN), explained.join(",")).unwrap();
    };
    for pattern in PATTERNS {
        for place in PLACES { answer(pattern, &format!("events {{ }}\n{}\n", place.replace('@', &pattern.replace('\\', "\\\\")))) }
    }
    let mut paths: Vec<String> = std::env::args().skip(1).collect();
    paths.sort();
    for path in paths {
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        for conf in configurations(&text) { answer(&path, &expanded(&conf)) }
    }
}
