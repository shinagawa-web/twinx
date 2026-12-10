use super::*;
use std::io::Write;
use std::time::Instant;

type Shape = (&'static str, fn(usize) -> String, usize);

const SHAPES: [Shape; 9] = [
    ("one listen, many names", |n| (0..n).map(|i| format!("server {{\nlisten 127.0.0.1:8080;\nserver_name a{i}.example.com;\nreturn 200;\n}}\n")).collect(), 4000),
    ("one listen, ssl", |n| (0..n).map(|i| format!("server {{\nlisten 127.0.0.1:8443 ssl;\nserver_name a{i}.example.com;\nssl_reject_handshake on;\n}}\n")).collect(), 2000),
    ("many listens", |n| (0..n).map(|i| format!("server {{\nlisten 127.0.{}.{}:8080;\nserver_name a{i}.example.com;\nreturn 200;\n}}\n", i / 250, i % 250 + 1)).collect(), 2000),
    ("many locations", |n| format!("server {{\nlisten 127.0.0.1:8080;\n{}}}\n", (0..n).map(|i| format!("location /a{i}/ {{\nreturn 200;\n}}\n")).collect::<String>()), 4000),
    ("many locations, two regexes", |n| format!("server {{\nlisten 127.0.0.1:8080;\nlocation ~ \\.php$ {{\n}}\nlocation ~ \\.(gif|jpg)$ {{\n}}\n{}}}\n", (0..n).map(|i| format!("location ^~ /a{i}/ {{\nreturn 200;\n}}\nlocation /b{i} {{\nreturn 200;\n}}\n")).collect::<String>()), 1000),
    ("many upstreams", |n| (0..n).map(|i| format!("upstream u{i} {{\nserver 127.0.0.1:8081;\n}}\n")).chain((0..n).map(|i| format!("server {{\nlisten 127.0.0.1:8080;\nserver_name a{i}.example.com;\nlocation / {{\nproxy_pass http://u{i};\n}}\n}}\n"))).collect(), 2000),
    ("large map", |n| format!("map $host $m {{\nhostnames;\n{}}}\nserver {{\nlisten 127.0.0.1:8080;\n}}\n", (0..n).map(|i| format!("a{i}.example.com {i};\n*.b{i}.example.com {i};\n")).collect::<String>()), 5000),
    ("large geo", |n| format!("geo $g {{\n{}}}\nserver {{\nlisten 127.0.0.1:8080;\n}}\n", (0..n).map(|i| format!("10.{}.{}.0/24 {i};\n", i / 256, i % 256)).collect::<String>()), 10000),
    ("many set variables", |n| (0..n).map(|i| format!("server {{\nlisten 127.0.0.1:8080;\nserver_name a{i}.example.com;\nset $v{i} {i};\nreturn 200 $v{i};\n}}\n")).collect(), 2000),
];

#[test]
fn times() {
    let dir = std::env::temp_dir().join(format!("twinx-growth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = String::new();
    for (name, shape, n) in SHAPES {
        for n in [n, 4 * n] {
            let text = format!("events {{\nworker_connections 100000;\n}}\nhttp {{\n{}}}\n", shape(n));
            let start = Instant::now();
            let main = parse(&text, Path::new("t.conf")).unwrap();
            let parsed = start.elapsed();
            let start = Instant::now();
            let was = read(&main, &dir, &crate::host::Os, None);
            let reading = start.elapsed();
            if let Err(e) = &was { out.push_str(&format!("TIMES {name}: {}\n", e.error)) }
            if let Ok(Read { error: Err(e), .. }) = &was { out.push_str(&format!("TIMES {name}: {e}\n")) }
            drop(was);
            let start = Instant::now();
            let checked = check(&main, &dir, &crate::host::Os, Vec::new()).0.map(|_| ()).map_err(|r| r.error);
            let checking = start.elapsed();
            let start = Instant::now();
            let built = build_refusing(&main, &dir, &crate::host::Os).map(|_| ()).map_err(|r| r.error);
            let building = start.elapsed();
            out.push_str(&format!("TIMES {name} | {n} | {} KB | parse {parsed:.2?} | read {reading:.2?} | check {checking:.2?} {checked:?} | read+build {building:.2?} {built:?}\n", text.len() / 1024));
            if name == "many listens" {
                let config = build_refusing(&main, &dir, &crate::host::Os).map_err(|r| r.error).unwrap();
                let start = Instant::now();
                let opened = crate::http::bind(&config, &[], |_| ()).map(|l| l.len());
                let opening = start.elapsed();
                out.push_str(&format!("TIMES bind {n} | {opening:.2?} {opened:?}\n"));
            }
            let _ = std::io::stderr().write_all(std::mem::take(&mut out).as_bytes());
        }
    }
}
