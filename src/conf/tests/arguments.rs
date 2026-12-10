use super::*;
use twinx_engine::nginx_directives::{Args, Context, NGINX_DIRECTIVES};
use twinx_engine::twinx_directives::{MANY, TWINX_DIRECTIVES};

struct Offline;

impl Host for Offline {
    fn root(&self) -> bool { true }
    fn cpus(&self) -> usize { 2 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { Some("offline".into()) }
    fn user(&self, _: &str) -> std::io::Result<u32> { Ok(1) }
    fn group(&self, _: &str) -> std::io::Result<u32> { Ok(1) }
    fn resolve(&self, _: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { Ok(vec![([127, 0, 0, 1], port).into()]) }
    fn addrinfo(&self, _: &str) -> Vec<std::net::IpAddr> { vec![[127, 0, 0, 1].into()] }
    fn trial_map(&self, _: usize) -> Result<Box<dyn std::any::Any>, String> { Ok(Box::new(())) }
    fn files(&self) -> &dyn crate::config::Files { &crate::disk::Disk }
}

fn directive(name: &str, args: Vec<String>, block: Option<Vec<Directive>>) -> Directive {
    Directive { name: name.into(), args, block, at: "t.conf:1".into(), end: "t.conf:1".into() }
}

fn placed(ctx: Context, d: Directive) -> Vec<Directive> {
    use Context::*;
    let around = |name: &str, args: &[&str], d: Directive| directive(name, args.iter().map(|a| a.to_string()).collect(), Some(vec![d]));
    let main = match ctx {
        Main | Any => d,
        Events => return vec![around("events", &[], d)],
        Http => around("http", &[], d),
        HttpServer => around("http", &[], around("server", &[], d)),
        HttpLocation => around("http", &[], around("server", &[], around("location", &["/"], d))),
        HttpUpstream => around("http", &[], around("upstream", &["u"], d)),
        HttpServerIf => around("http", &[], around("server", &[], around("if", &["($uri)"], d))),
        HttpLocationIf => around("http", &[], around("server", &[], around("location", &["/"], around("if", &["($uri)"], d)))),
        HttpLimitExcept => around("http", &[], around("server", &[], around("location", &["/"], around("limit_except", &["GET"], d)))),
        Stream => around("stream", &[], d),
        StreamServer => around("stream", &[], around("server", &[], d)),
        StreamUpstream => around("stream", &[], around("upstream", &["u"], d)),
        Mail => around("mail", &[], d),
        MailServer => around("mail", &[], around("server", &[], d)),
    };
    if main.name == "events" { vec![main] } else { vec![directive("events", Vec::new(), Some(Vec::new())), main] }
}

fn commands() -> Vec<(&'static str, Context, usize, bool)> {
    let most = |args: Args| match args {
        Args::Counts(n) => n.iter().copied().max().map_or(0, usize::from),
        Args::Flag => 1,
        Args::OneOrMore | Args::Any => 2,
        Args::TwoOrMore => 3,
    };
    let nginx = NGINX_DIRECTIVES.iter().flat_map(|d| d.contexts.iter().map(move |&c| (d.name, c, most(d.args), d.block)));
    let twinx = TWINX_DIRECTIVES.iter().flat_map(|d| d.1.iter().map(move |&c| (d.0, c, if d.3 == MANY { d.2 + 1 } else { d.3 }, d.4)));
    let mut all: Vec<_> = nginx.chain(twinx).filter(|c| c.0 != "include").collect();
    all.sort_by_key(|c| (c.0, c.1 as u8, std::cmp::Reverse(c.2)));
    all.dedup_by_key(|c| (c.0, c.1 as u8));
    all
}

fn odd() -> Vec<String> {
    let mut odd: Vec<String> = [
        "", "$", "${", "${a", "$uri", "$あ", "-1", "0", "99999999999999999999", "18446744073709551615", "9223372036854775807", "9223372036854775807s", "99999999999999999d", "1-あ", "@99h99m", "@あ", "あ", "あ%", "あ=あ", "あ:あ",
        "[", "[::1", "[あ]:1", "127.0.0.1:99999", ":", "=", "~", "~(", "~*あ", "^~あ", "*.", ".", "/", "unix:", "unix:あ:あ", "http://", "http://あああ", "http://unix:あ", "http://[あ",
        "zone=a:", "zone=a:99999999999999m", "keys_zone=a:99999999999999m", "levels=あ", "rate=99999999999999999999r/s", "burst=18446744073709551615", "shared:", "shared:a:99999999999999m", "syslog:", "syslog:server=あ",
    ].map(String::from).to_vec();
    odd.push("x".repeat(5000));
    odd
}

fn panics((name, ctx, most, block): (&str, Context, usize, bool), odd: &[String], dir: &Path) -> Vec<String> {
    let mut slow = Vec::new();
    for n in 0..=most.min(4) + 1 {
        let taken = twinx_engine::directive_checks::nginx_takes(name, Some(ctx), n);
        for (i, value) in odd.iter().enumerate() {
            if n == 0 && i > 0 || i > 1 && !taken { break }
            for usual in [None, Some("$a"), Some("1")] {
                if n < 2 && usual.is_some() { break }
                let args: Vec<String> = (0..n).map(|k| usual.filter(|_| k + 1 < n).map_or_else(|| value.clone(), String::from)).collect();
                let inner = block.then(|| if i % 2 == 0 { Vec::new() } else { vec![directive(value, Vec::new(), None), directive(value, vec![value.clone()], None)] });
                let main = placed(ctx, directive(name, args.clone(), inner));
                let begun = std::time::Instant::now();
                twinx_engine::check::check(&main);
                let engine = begun.elapsed();
                let run = std::panic::AssertUnwindSafe(|| drop(check(&main, dir, &Offline, Vec::new())));
                if let Err(e) = std::panic::catch_unwind(run) {
                    let why = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
                    let args: Vec<String> = args.iter().map(|a| a.chars().take(30).collect()).collect();
                    return vec![format!("PANIC {name} {args:?} in {ctx:?}: {}", why.chars().take(200).collect::<String>())]
                }
                let all = begun.elapsed();
                slow.push(format!("{:09} {:09} {name} {:?} {ctx:?}", all.as_micros(), engine.as_micros(), args.iter().map(|a| a.chars().take(30).collect::<String>()).collect::<Vec<_>>()));
            }
        }
    }
    slow
}

#[test]
fn no_directive_panics_on_odd_arguments() {
    let dir = analysis_dir("odd-arguments");
    std::fs::create_dir_all(&dir).unwrap();
    let (all, odd) = (commands(), odd());
    assert!(all.len() > 1000, "{}", all.len());
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let failed: Vec<String> = std::thread::scope(|s| {
        let running: Vec<_> = (0..threads).map(|t| {
            let (all, odd, dir) = (&all, &odd, &dir);
            s.spawn(move || all.iter().skip(t).step_by(threads).flat_map(|&c| panics(c, odd, dir)).collect::<Vec<_>>())
        }).collect();
        running.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    let mut failed = failed;
    failed.sort_by(|a, b| b.cmp(a));
    let part = |l: &String, n: usize| l.split(' ').nth(n).and_then(|t| t.parse::<u64>().ok()).unwrap_or(0);
    let mut names: HashMap<&str, u64> = HashMap::new();
    for l in &failed { *names.entry(l.split(' ').nth(2).unwrap_or("")).or_default() += part(l, 0) }
    let mut names: Vec<_> = names.into_iter().collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.1));
    panic!("TIMES {} calls, all {} us, engine {} us, median {}\n{}\n{:?}", failed.len(), failed.iter().map(|l| part(l, 0)).sum::<u64>(), failed.iter().map(|l| part(l, 1)).sum::<u64>(), failed[failed.len() / 2], failed[..60].join("\n"), &names[..40]);
}

#[test]
fn directives_read_ahead_are_refused_in_order() {
    let refused = |text: &str| build_text(text).err().unwrap_or_default();
    assert_eq!(refused("ssl_object_cache_inheritable;"), "invalid number of arguments in \"ssl_object_cache_inheritable\" directive in t.conf:1");
    assert!(build_text("http { server { location /a/ { proxy_pass http://127.0.0.1:1/あああ; } } }").is_ok());
    let conf = parse("events { } http { server { location /a/ { proxy_pass http://あああ; } } }", Path::new("t.conf")).unwrap();
    assert!(check(&conf, &std::env::temp_dir(), &Offline, Vec::new()).0.is_ok());
}
