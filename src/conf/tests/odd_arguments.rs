use super::*;
use std::io::Write;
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

static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static SPENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn odd() -> Vec<String> {
    let mut odd: Vec<String> = [
        "", "$", "あ", "-1", "${", "${a", "$uri", "0", "18446744073709551615", "9223372036854775807", "213503982334602d", "@あ", "あ=あ", "あ:あ", "[あ]:1", "127.0.0.1:99999", "~(", "*.", "unix:あ:あ", "http://あああ",
        "zone=a:99999999999999m", "levels=あ", "shared:a:99999999999999m", "syslog:server=あ",
    ].map(String::from).to_vec();
    odd.push("x".repeat(5000));
    odd
}

fn family(ctx: Context) -> Context {
    use Context::*;
    match ctx {
        HttpServer | HttpLocation | HttpServerIf | HttpLocationIf | HttpLimitExcept => Http,
        StreamServer => Stream,
        MailServer => Mail,
        other => other,
    }
}

fn served(main: &[Directive], dir: &Path) {
    let Ok(mut read) = read(main, dir, &Offline, None) else { return };
    let journal = std::mem::take(&mut read.journal);
    drop(crate::conf::journal::check(journal, read.error.clone(), &Offline));
    drop(build_read(read, &Default::default()));
}

fn panics((name, ctx, most, block): (&str, Context, usize, bool), odd: &[String], dir: &Path) -> Option<String> {
    for n in 0..=most.min(4) + 1 {
        let values = if n == 0 { 1 } else if twinx_engine::directive_checks::nginx_takes(name, Some(ctx), n) { odd.len() } else { 2 };
        for (i, value) in odd[..values].iter().enumerate() {
            for usual in [None, Some(["$a", "1"][i % 2])] {
                if n < 2 && usual.is_some() { break }
                if n > 1 && usual.is_none() && i > 2 { continue }
                let args: Vec<String> = (0..n).map(|k| usual.filter(|_| k + 1 < n).map_or_else(|| value.clone(), String::from)).collect();
                let inner = block.then(|| if i % 2 == 0 { Vec::new() } else { vec![directive(value, Vec::new(), None), directive(value, vec![value.clone()], None)] });
                let main = placed(ctx, directive(name, args.clone(), inner));
                let run = std::panic::AssertUnwindSafe(|| {
                    served(&main, dir);
                    if i > 2 { return }
                    drop(check(&main, dir, &Offline, Vec::new()));
                    twinx_engine::check::check(&main);
                });
                let begun = std::time::Instant::now();
                let ran = std::panic::catch_unwind(run);
                if begun.elapsed().as_millis() > 40 { let _ = writeln!(std::io::stderr(), "SLOW {:?} {name} {n} {i} {:?} {usual:?} {ctx:?}", begun.elapsed(), value.chars().take(20).collect::<String>()); }
                CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                SPENT.fetch_add(begun.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
                if let Err(e) = ran {
                    let why = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
                    let args: Vec<String> = args.iter().map(|a| a.chars().take(30).collect()).collect();
                    return Some(format!("{name} {args:?} in {ctx:?}: {}", why.chars().take(200).collect::<String>()))
                }
            }
        }
    }
    None
}

#[test]
fn no_directive_panics_on_odd_arguments() {
    let dir = analysis_dir("odd-arguments");
    std::fs::create_dir_all(&dir).unwrap();
    let (all, odd) = (commands(), odd());
    assert!(all.len() > 1000, "{}", all.len());
    let first = |i: usize| !all[..i].iter().rev().take_while(|c| c.0 == all[i].0).any(|c| family(c.1) == family(all[i].1));
    let work: Vec<_> = (0..all.len()).map(|i| (all[i], if first(i) { &odd[..] } else { &odd[..3] })).collect();
    let begun = std::time::Instant::now();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let take = || std::iter::from_fn(|| work.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))).filter_map(|&(c, odd)| panics(c, odd, &dir)).collect::<Vec<_>>();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let failed: Vec<String> = std::thread::scope(|s| {
        let running: Vec<_> = (0..threads).map(|_| s.spawn(take)).collect();
        running.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    let _ = writeln!(std::io::stderr(), "odd arguments searched in {:?}, {CALLS:?} calls, {SPENT:?} us", begun.elapsed());
    assert!(failed.is_empty(), "{} panics\n{}", failed.len(), failed.join("\n"));
}
