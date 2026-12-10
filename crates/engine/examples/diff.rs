use std::io::{BufRead, Write};
use std::time::{Duration, Instant};
use twinx_engine::backtrack::{Backtrack, Steps};

fn unhex(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect() }

fn main() {
    if std::env::args().nth(1).as_deref() == Some("time") { return time() }
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split(' ');
        let caseless = words.next() == Some("i");
        let pattern = twinx_engine::vars::text(&unhex(words.next().unwrap()));
        let re = match Backtrack::new(&pattern, caseless) {
            Ok(mut re) => { if std::env::args().nth(1).as_deref() == Some("first") { re.remember_after = 0 } re }
            Err(e) => { writeln!(out, "refused {}", e.shown("").replace('\n', "~")).unwrap(); continue }
        };
        let all: Vec<String> = words.map(|s| match re.find(&unhex(s), &Steps::default()) {
            Err(_) => "limit".into(),
            Ok(None) => "none".into(),
            Ok(Some(spans)) => spans.iter().map(|s| s.as_ref().map_or("-".to_string(), |s| format!("{}:{}", s.start, s.end))).collect::<Vec<_>>().join(","),
        }).collect();
        writeln!(out, "ok {}", all.join(" ")).unwrap();
    }
}

fn time() {
    let long = "a".repeat(8000);
    let list = |from: usize, n: usize| format!("(?:{})(?!=ok)", (from..from + n).map(|n| format!("w{n}")).collect::<Vec<_>>().join("|"));
    let (w64, w35, w8, slow) = (list(101, 64), list(101, 35), list(101, 8), (0..64).map(|n| format!("\\w+{n}x")).collect::<Vec<_>>().join("|") + "(?!y)");
    let cases = [
        (&*w64, format!("{}w164", "w".repeat(8000))), (&*w64, format!("{}w164", "w1".repeat(4000))), (&*w35, format!("{}w135", "w".repeat(8000))), (&*w8, "w".repeat(8003)), (&*slow, long.clone()),
        ("(\\w+)=\\1(?!x)", format!("/{}/1=1", "a".repeat(800))), ("(?:a|b)*+z", format!("{long}/z")), ("(?:a|b)*+z", "a".repeat(600)), ("(?:(a)|b)*+z", long.clone()),
        ("^(a+)+(?!b)$", format!("{long}!")), ("^(a+)+(?!b)$", format!("/{long}c")), ("^(a|aa)+(?!b)$", format!("{long}!")), ("^(a*)*(?!b)c", long.clone()),
        ("/(?!.*x)y", "/".repeat(8000)), ("(a+)\\1\\1b", long.clone()), ("(?:(?=(a*))a)*b", long.clone()), ("(?:.*)(?:.*)(?:.*)(?!b)c", long.clone()),
        ("(?>a*)b", long.clone()), ("(?:(?>(a)*)b|a)*c", long.clone()), ("(?<=a{4000})b", long.clone()),
        ("\\w+\\.php(?!x)", format!("/{long}/x.php")), ("(?=.*bot)(?!.*google)", long.clone()), ("(?=.*?bot)(?!.*google)", long.clone()), ("^(a+)+\\1$", format!("{long}!")), ("^(a|aa)+\\1$", format!("{long}!")), ("(?:(a)|b)*\\1z", long.clone()), ("(?:a|b)*+z", long.clone()), ("(?:(?:a?b?c?)*d?)*z(?!a)", long.clone()), ("(?:a?){200}(?!b)z", long.clone()),
        ("(?:(a)(a)|(a))*(?!a)b", long.clone()), ("(?:((((a)))))*(?!a)b", long.clone()), ("(?=(?:(?:(a)|b)*))z", long.clone()), ("(?:(?=(?:(a))*)(?!b))z", long.clone()), ("(?>(?>(?>(?>(?:(a))*))))z", long.clone()),
        ("(a*?)\\1(?!b)c", long.clone()), ("(?i)(a+)\\1\\1b", long.clone()), ("a(?=a{0,4000}b)", long.clone()), ("(?:a|b|c|d|e|f)*(?!a)z", long.clone()), ("[ab]*[ac]*[ad]*(?!b)z", long.clone()), ("a*(?!b)z", long.clone()),
    ];
    let mut worst = Duration::ZERO;
    for (pattern, text) in &cases {
        let re = Backtrack::new(pattern, false).unwrap();
        let mut most = Duration::ZERO;
        let mut least = Duration::MAX;
        let mut end = "";
        let mut left = 0;
        for _ in 0..9 {
            let steps = Steps::default();
            let before = Instant::now();
            let got = re.find(text.as_bytes(), &steps);
            let took = before.elapsed();
            (most, least) = (most.max(took), least.min(took));
            (end, left) = (if got.is_err() { "limit" } else if got.unwrap().is_some() { "match" } else { "none" }, steps.left());
        }
        worst = worst.max(most);
        println!("TIME {} on {} max {most:?} min {least:?} {end} steps {}", &pattern[..pattern.len().min(40)], text.len(), twinx_engine::backtrack::STEPS - left);
    }
    println!("TIME worst single {worst:?}");
    for n in [1, 10, 50] {
        let (mut most, mut which) = (Duration::ZERO, "");
        for (pattern, text) in &cases {
            let re = Backtrack::new(pattern, false).unwrap();
            let steps = Steps::default();
            let before = Instant::now();
            for _ in 0..n { let _ = re.find(text.as_bytes(), &steps); }
            let took = before.elapsed();
            if took > most { (most, which) = (took, pattern) }
        }
        println!("TIME worst of one request with {n} matches {most:?} {}", &which[..which.len().min(40)]);
    }
    let re = Backtrack::new("/\\.(?!well-known)", false).unwrap();
    let plain = regex::bytes::Regex::new("(?-u)/\\.(?:[^w]|w[^e])").unwrap();
    for text in ["/static/css/main.css".to_string(), "/a".repeat(4000)] {
        let before = Instant::now();
        for _ in 0..1000 { std::hint::black_box(re.find(text.as_bytes(), &Steps::default()).unwrap()); }
        let ours = before.elapsed() / 1000;
        let before = Instant::now();
        for _ in 0..1000 { std::hint::black_box(plain.is_match(text.as_bytes())); }
        println!("TIME usual pattern on {} bytes: ours {ours:?}, a similar one on regex {:?}", text.len(), before.elapsed() / 1000);
    }
}
