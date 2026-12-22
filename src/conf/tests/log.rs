use super::*;

#[test]
fn inherits_and_overrides_access_log() {
    let c = build_text(
        "http { log_format f '$uri' ' $status'; access_log a.log; server { listen 127.0.0.1:8080; \
         location /x { access_log b.log f; return 200 'ok $uri'; } location /y { } } }",
    )
    .unwrap();
    let s = &c.servers[0];
    assert_eq!(s.listen, vec!["127.0.0.1:8080".parse().unwrap()]);
    assert_eq!(s.locations[0].level.access_log[0].format.line.0.len(), 3);
    assert_eq!(return_code(&s.locations[0].level), 200);
    assert_eq!(s.locations[1].level.access_log[0].format.line.0.len(), 16);
}

#[test]
fn inherits_and_overrides_error_log() {
    let c = build_text("http { server { location /a { error_log a2.log; error_log b2.log info; } location /b { } } } error_log m.log; error_log n.log warn;").unwrap();
    let logs = |l: usize| c.servers[0].locations[l].level.error_log.iter().map(|e| e.1).collect::<Vec<_>>();
    assert_eq!((logs(0), logs(1)), (vec![4, 1], vec![4, 3]));
    assert!(build_text("http { } error_log;").is_err());
}

#[test]
fn error_log_levels() {
    for text in ["error_log a.log bogus;", "http { error_log a.log bogus; }", "http { server { location / { error_log stderr bogus; } } }", "error_log a.log warn debug_http;"] {
        let word = if text.contains("bogus") { "bogus" } else { "debug_http" };
        assert_eq!(build_text(text).unwrap_err(), format!("invalid log level \"{word}\" in t.conf:1"), "{text}");
    }
    assert_eq!(build_text("error_log a.log warn error;").unwrap_err(), "duplicate log level \"error\" in t.conf:1");
    assert_eq!(build_text("http { error_log a.log debug_http warn; }").unwrap_err(), "duplicate log level \"warn\" in t.conf:1");
    let c = build_text("error_log a.log debug_http debug_core; http { server { error_log b.log debug_http; } }").unwrap();
    assert_eq!((c.notice_logs.len(), c.warn_logs.len(), c.servers[0].level.error_log[0].1), (1, 1, 0));
}

#[test]
fn error_log_targets() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    let c = build_text("error_log stderr warn; http { error_log stderr; }").unwrap();
    assert!(!dir.join("stderr").exists() && c.logs.is_empty());
    assert_eq!((c.warn_logs.len(), c.servers.len()), (1, 0));
    assert_eq!(build_text("error_log memory:1m;").unwrap_err(), "nginx was built without debug support in t.conf:1");
    assert_eq!(build_text("http { server { error_log memory:1m; } }").unwrap_err(), "nginx was built without debug support in t.conf:1");
    let c = build_text("error_log syslog:server=127.0.0.1:5140,facility=user,severity=alert,tag=t_1 warn; http { server { access_log syslog:severity=alert,server=localhost,nohostname; } }").unwrap();
    let syslog = c.warn_logs[0].syslog.as_ref().unwrap();
    assert_eq!((syslog.facility, syslog.severity, syslog.tag.as_str(), syslog.hostname.is_some()), (1, None, "t_1", true));
    let Target::File(log) = &c.servers[0].level.access_log[0].target else { panic!() };
    assert_eq!(log.syslog, Some(crate::log::Syslog { facility: 23, severity: Some(1), tag: "nginx".into(), hostname: None }));
    for (params, e) in [("", "unknown syslog parameter \"\""), ("nohostname", "no syslog server specified"), ("server=a,b", "unknown syslog parameter \"b\""), ("server=a,facility=x", "unknown syslog facility \"x\""), ("server=a,severity=x", "unknown syslog severity \"x\""), ("server=a,tag=a-b", "syslog \"tag\" only allows alphanumeric characters and underscore"), (&format!("server=a,tag={}", "a".repeat(33)), "syslog tag length exceeds 32"), ("server=host.invalid", "host not found in syslog server \"host.invalid\"")] {
        assert_eq!(build_text(&format!("error_log syslog:{params};")).unwrap_err(), format!("{e} in t.conf:1"));
    }
    let (built, notes) = analyzed("error_log syslog:server=host.invalid;");
    assert!(built.is_ok() && notes.is_empty(), "{notes:?}");
}

#[test]
fn access_log_parameters_and_cache() {
    let c = build_text(
        "http { log_format j escape=json $uri; open_log_file_cache max=3 inactive=20s min_uses=2 valid=1m; server { \
         access_log l_$arg_n j if=$arg_x; access_log b.log j gzip=9 buffer=1k flush=100ms; location / { open_log_file_cache off; access_log a.log j gzip; } } }",
    )
    .unwrap();
    let (s, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    let log = &s.access_log[0];
    assert_eq!((log.format.escape, log.gzip, log.condition.is_some()), (Escape::Json, None, true));
    assert_eq!((s.access_log[1].gzip, s.access_log[1].buffer.is_some()), (Some(9), true));
    assert!(matches!(log.target, Target::Path(_)) && matches!(l.access_log[0].target, Target::File(_)));
    let cache = s.log_cache.as_ref().unwrap();
    assert_eq!((cache.max, cache.inactive, cache.min_uses, cache.valid), (3, Duration::from_secs(20), 2, Duration::from_secs(60)));
    assert!(l.log_cache.is_none() && l.access_log[0].gzip == Some(1));
    for (text, e) in [
        ("log_format x escape=html $uri;", "unknown log format escaping \"html\""),
        ("access_log a.log combined flush=1s;", "no buffer is defined for access_log \"a.log\""),
        ("access_log a.log combined gzip=10;", "invalid compression level \"10\""),
        ("access_log a.log combined buffer=x;", "invalid buffer size \"x\""),
        ("access_log a.log combined flush=x;", "invalid flush time \"x\""),
        ("access_log a.log combined buffer=0;", "invalid buffer size \"0\""),
        ("access_log a.log combined gzip buffer=0k;", "invalid buffer size \"0k\""),
        ("access_log a.log combined buffer=4k flush=0;", "invalid flush time \"0\""),
        ("access_log a.log combined buffer=4k flush=0ms;", "invalid flush time \"0ms\""),
        ("access_log a.log combined bad;", "invalid parameter \"bad\""),
        ("access_log l_$host.log combined buffer=4k;", "buffered logs cannot have variables in name"),
        ("access_log l_$host.log combined gzip;", "buffered logs cannot have variables in name"),
        ("access_log syslog:server=127.0.0.1 combined buffer=4k;", "logs to syslog cannot be buffered"),
        ("access_log syslog:server=127.0.0.1 combined gzip;", "logs to syslog cannot be buffered"),
        ("access_log a.log combined buffer=4k; access_log a.log combined buffer=8k;", "access_log \"a.log\" already defined with conflicting parameters"),
        ("access_log a.log combined buffer=4k; access_log a.log combined gzip buffer=4k;", "access_log \"a.log\" already defined with conflicting parameters"),
        ("open_log_file_cache inactive=1s;", "\"open_log_file_cache\" must have \"max\" parameter"),
        ("open_log_file_cache max=x;", "invalid \"open_log_file_cache\" parameter \"max=x\""),
        ("open_log_file_cache max;", "invalid \"open_log_file_cache\" parameter \"max\""),
    ] {
        assert_eq!(build_text(&format!("http {{ {text} }}")).unwrap_err(), format!("{e} in t.conf:1"));
    }
}

#[test]
fn access_logs_to_one_file_share_one_buffer() {
    let c = build_text("http { server { access_log a.log; access_log a.log combined buffer=4k; access_log a.log combined buffer=4k; access_log b.log; } }").unwrap();
    let logs = &c.servers[0].level.access_log;
    let buffer = |i: usize| logs[i].buffer.as_ref().unwrap();
    assert!(Arc::ptr_eq(buffer(0), buffer(1)) && Arc::ptr_eq(buffer(0), buffer(2)));
    assert!(logs[3].buffer.is_none());
}

#[test]
fn a_later_reading_error_wins_over_a_failing_log_open() {
    for (text, line) in [
        ("http {\naccess_log /nonexistent/twinx-c1/a.log;\nlog_not_found bogus;\n}", 3),
        ("error_log /nonexistent/twinx-c1/a.log;\nhttp {\nlog_not_found bogus;\n}", 3),
        ("http {\nserver {\nerror_log /nonexistent/twinx-c1/a.log;\nlog_not_found bogus;\n}\n}", 4),
        ("http {\nlog_not_found bogus;\naccess_log /nonexistent/twinx-c1/a.log;\n}", 2),
    ] {
        let e = build_text(text).unwrap_err();
        assert_eq!(e, format!("invalid value \"bogus\" in \"log_not_found\" directive, it must be \"on\" or \"off\" in t.conf:{line}"));
    }
    let e = build_text("http {\naccess_log /nonexistent/twinx-c1/a.log;\n}").unwrap_err();
    assert!(e.starts_with("open() \"/nonexistent/twinx-c1/a.log\" failed (") && e.ends_with(" in t.conf:2"), "{e}");
}

#[test]
fn access_log_is_built_from_its_plain_value() {
    let text = "http { log_format f $uri; access_log logs/$host.log f if=$arg_a; server { listen 127.0.0.1:8080; } }";
    let (a, b) = (build_text(text).unwrap(), build_text(text).unwrap());
    let logs = &a.servers[0].level.access_log;
    assert_eq!(logs.len(), 1);
    assert!(matches!(logs[0].target, crate::log::Target::Path(_)) && logs[0].condition.is_some());
    assert_eq!(format!("{logs:?}"), format!("{:?}", b.servers[0].level.access_log));
    for logs in ["access_log off;", "access_log logs/$host.log f if=$arg_a; access_log off;", "access_log off; access_log logs/$host.log f if=$arg_a;", "access_log off; access_log off;"] {
        let c = build_text(&format!("http {{ log_format f $uri; {logs} server {{ listen 127.0.0.1:8080; }} }}")).unwrap();
        assert!(c.servers[0].level.access_log.is_empty(), "{logs}");
    }
    assert!(build_text("http { access_log logs/a.log nope; }").unwrap_err().contains("unknown log format \"nope\" in t.conf:1"));
    let found = |name: &str| format!("{:?}", build_text(&format!("http {{ log_format Main $uri; log_format main $host; log_format Combined $uri; access_log logs/$host.log {name}; server {{ listen 127.0.0.1:8080; }} }}")).unwrap().servers[0].level.access_log[0].format);
    assert_eq!((found("main"), found("MAIN"), found("Combined")), (found("Main"), found("Main"), found("combined")));
    assert_ne!(found("main"), found("combined"));
}

#[test]
fn error_log_is_built_from_its_plain_value() {
    let c = build_text("error_log m.log notice; http { error_log a.log info; error_log syslog:server=127.0.0.1:5140,tag=t warn; error_log stderr; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; error_log a.log debug_http; location / { } } }").unwrap();
    let (http, server) = (&c.servers[0].level.error_log, &c.servers[1].locations[0].level.error_log);
    assert_eq!((http.iter().map(|e| e.1).collect::<Vec<_>>(), server.iter().map(|e| e.1).collect::<Vec<_>>()), (vec![1, 3, 4], vec![0]));
    assert!(Arc::ptr_eq(&http[0].0, &server[0].0) && !Arc::ptr_eq(&http[0].0, &http[2].0));
    let syslog = http[1].0.syslog.as_ref().unwrap();
    assert_eq!((syslog.severity, syslog.tag.as_str(), syslog.hostname.is_some()), (None, "t", true));
    assert!(http[0].0.syslog.is_none() && http[2].0.syslog.is_none());
    assert_eq!((c.notice_logs.len(), c.warn_logs.len()), (1, 1));
    assert_eq!(build_text("http { server { error_log a.log bogus; } }").unwrap_err(), "invalid log level \"bogus\" in t.conf:1");
    assert_eq!(build_text("stream { error_log a.log warn error; }").unwrap_err(), "duplicate log level \"error\" in t.conf:1");
    assert_eq!(build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:25; error_log memory:1m; } }").unwrap_err(), "nginx was built without debug support in t.conf:1");
    assert_eq!(build_text("error_log syslog:server=a,facility=x;").unwrap_err(), "unknown syslog facility \"x\" in t.conf:1");
}

fn log_name(c: &Config, log: &Arc<crate::log::Log>) -> String {
    c.logs.iter().find(|(_, l)| Arc::ptr_eq(l, log)).map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).unwrap()
}

fn access_names(c: &Config, level: &Level) -> Vec<String> {
    level.access_log.iter().map(|l| match &l.target { Target::File(f) => log_name(c, f), Target::Path(_) => "path".into() }).collect()
}

fn if_levels(level: &Level) -> Vec<&Level> {
    level.script.iter().filter_map(|op| if let Op::If(_, _, l, _) = op { Some(&**l) } else { None }).collect()
}

fn same_access(a: &Level, b: &Level) -> bool {
    a.access_log.len() == b.access_log.len() && a.access_log.iter().zip(&b.access_log).all(|(x, y)| Arc::ptr_eq(x, y))
}

#[test]
fn installed_access_logs_follow_http_server_locations_ifs_and_limit_except() {
    let text = "http { log_format f $uri; access_log h.log; \
        server { listen 127.0.0.1:8080; access_log s.log f; access_log s2.log; \
            location /a { access_log a.log; if ($arg_x) { access_log i.log; } if ($arg_y) { } limit_except GET { access_log off; } location /a/n { } } \
            location /b { limit_except GET { } } \
            location /c { access_log off; if ($arg_z) { access_log z.log f; } } } \
        server { listen 127.0.0.1:8081; if ($arg_q) { return 204; } location /d { limit_except GET { access_log l.log; } } } }";
    let c = build_text(text).unwrap();
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let l = &s.locations;
    let (a, n, b, cl, d) = (&l[0].level, &l[1].level, &l[2].level, &l[3].level, &t.locations[0].level);
    let names = |level: &Level| access_names(&c, level);
    assert_eq!(names(&s.level), ["s.log", "s2.log"]);
    assert_eq!((s.level.access_log[0].format.line.0.len(), s.level.access_log[1].format.line.0.len()), (1, 16));
    assert_eq!((names(a), names(n), names(b), names(cl)), (vec!["a.log".to_string()], vec!["a.log".to_string()], vec!["s.log".to_string(), "s2.log".to_string()], vec![]));
    let a_ifs = if_levels(a);
    assert_eq!((a_ifs.len(), names(a_ifs[0]), names(a_ifs[1])), (2, vec!["i.log".to_string()], vec!["a.log".to_string()]));
    assert!(names(&*a.limit_except.as_ref().unwrap().1).is_empty());
    assert!(same_access(a, n) && same_access(a, a_ifs[1]) && same_access(&s.level, b) && same_access(b, &b.limit_except.as_ref().unwrap().1));
    let c_ifs = if_levels(cl);
    assert_eq!((names(c_ifs[0]), c_ifs[0].access_log[0].format.line.0.len()), (vec!["z.log".to_string()], 1));
    assert_eq!((names(&t.level), names(d), names(&*d.limit_except.as_ref().unwrap().1)), (vec!["h.log".to_string()], vec!["h.log".to_string()], vec!["l.log".to_string()]));
    let t_ifs = if_levels(&t.level);
    assert!(t_ifs.len() == 1 && same_access(&t.level, t_ifs[0]) && same_access(&t.level, d));
    assert!(build_text("http { server { if ($arg_x) { access_log x.log; } } }").unwrap_err().contains("\"access_log\" directive is not allowed here"));
}

#[test]
fn access_log_off_wins_in_its_block_and_is_inherited_with_it() {
    let text = "http { access_log h.log; \
        server { listen 127.0.0.1:8080; access_log off; access_log s.log; location /a { } location /b { access_log b.log; } \
            location /c { if ($arg_x) { access_log i.log; access_log off; } limit_except GET { access_log off; access_log l.log; } access_log c.log; } } \
        server { listen 127.0.0.1:8081; } }";
    let checks = |c: &Config| {
        let names = |level: &Level| access_names(c, level);
        let (s, l) = (&c.servers[0], &c.servers[0].locations);
        assert!(names(&s.level).is_empty() && names(&l[0].level).is_empty());
        assert_eq!((names(&l[1].level), names(&l[2].level), names(&c.servers[1].level)), (vec!["b.log".to_string()], vec!["c.log".to_string()], vec!["h.log".to_string()]));
        assert!(names(if_levels(&l[2].level)[0]).is_empty() && names(&*l[2].level.limit_except.as_ref().unwrap().1).is_empty());
        let mut files: Vec<_> = c.logs.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        files.sort();
        assert_eq!(files, ["b.log", "c.log", "h.log", "i.log", "l.log", "s.log"]);
    };
    checks(&build_text(text).unwrap());
    let (built, notes) = analyzed(text);
    checks(&built.unwrap());
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn access_log_off_takes_no_parameter() {
    for (text, parameter) in [
        ("http {\naccess_log off combined;\n}", "combined"),
        ("http { server { location / {\naccess_log off if=$arg_a x;\n} } }", "if=$arg_a"),
        ("http { server { location / { if ($arg_x) {\naccess_log off off;\n} } } }", "off"),
        ("http { server { location / { limit_except GET {\naccess_log off x;\n} } } }", "x"),
        ("stream { log_format f $remote_addr;\naccess_log off f;\n}", "f"),
        ("stream { server { listen 127.0.0.1:9000; return a;\naccess_log off buffer=4k;\n} }", "buffer=4k"),
    ] {
        let e = format!("invalid parameter \"{parameter}\" in t.conf:2");
        assert_eq!(build_text(text).unwrap_err(), e);
        assert_eq!(analyzed(text).0.unwrap_err(), e);
    }
}

#[test]
fn stream_access_log_needs_a_format() {
    for text in ["stream {\naccess_log a.log;\n}", "stream { server { listen 127.0.0.1:9000; return a;\naccess_log off; access_log $remote_addr.log;\n} }"] {
        assert_eq!(build_text(text).unwrap_err(), "log format is not specified in t.conf:2");
        assert_eq!(analyzed(text).0.unwrap_err(), "log format is not specified in t.conf:2");
    }
    assert_eq!(build_text("stream {\naccess_log a.log buffer=4k;\n}").unwrap_err(), "unknown log format \"buffer=4k\" in t.conf:2");
}

#[test]
fn stream_access_log_off_wins_in_its_block() {
    let text = "stream { log_format f $remote_addr; access_log off; access_log t.log f; server { listen 127.0.0.1:9000; return a; } \
        server { listen 127.0.0.1:9001; access_log a.log f; return a; } server { listen 127.0.0.1:9002; access_log b.log f; access_log off; return a; } }";
    for c in [build_text(text).unwrap(), analyzed(text).0.unwrap()] {
        assert_eq!(c.stream.iter().map(|s| s.logs.len()).collect::<Vec<_>>(), [0, 1, 0]);
        assert_eq!(c.logs.len(), 3);
    }
}

#[test]
fn installed_error_logs_follow_main_http_server_and_locations() {
    let text = "error_log m.log; error_log m2.log warn; http { \
        server { listen 127.0.0.1:8080; error_log s.log; \
            location /a { error_log a.log info; error_log a2.log; if ($arg_x) { return 204; } limit_except GET { } location /a/n { } } location /b { } } \
        server { listen 127.0.0.1:8081; if ($arg_q) { return 204; } location /c { limit_except GET { } } } }";
    let c = build_text(text).unwrap();
    let errors = |level: &Level| level.error_log.iter().map(|(l, n)| (log_name(&c, l), *n)).collect::<Vec<_>>();
    let same = |a: &Level, b: &Level| a.error_log.len() == b.error_log.len() && a.error_log.iter().zip(&b.error_log).all(|(x, y)| Arc::ptr_eq(&x.0, &y.0) && x.1 == y.1);
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let (a, n, b, cl) = (&s.locations[0].level, &s.locations[1].level, &s.locations[2].level, &t.locations[0].level);
    assert_eq!(errors(&s.level), [("s.log".to_string(), 4)]);
    assert_eq!(errors(a), [("a.log".to_string(), 1), ("a2.log".to_string(), 4)]);
    assert_eq!(errors(&t.level), [("m.log".to_string(), 4), ("m2.log".to_string(), 3)]);
    let ifs = if_levels(a);
    assert!(ifs.len() == 1 && same(a, ifs[0]) && same(a, &*a.limit_except.as_ref().unwrap().1) && same(a, n) && same(&s.level, b));
    let t_ifs = if_levels(&t.level);
    assert!(t_ifs.len() == 1 && same(&t.level, t_ifs[0]) && same(&t.level, cl) && same(cl, &*cl.limit_except.as_ref().unwrap().1));
    assert!(Arc::ptr_eq(&t.level.error_log[1].0, &c.warn_logs[0]));
    let c = build_text("error_log m.log; http { error_log h.log warn; server { listen 127.0.0.1:8080; location / { } } }").unwrap();
    let errors = |level: &Level| level.error_log.iter().map(|(l, n)| (log_name(&c, l), *n)).collect::<Vec<_>>();
    assert_eq!((errors(&c.servers[0].level), errors(&c.servers[0].locations[0].level)), (vec![("h.log".to_string(), 3)], vec![("h.log".to_string(), 3)]));
    assert!(build_text("http { server { location / { if ($arg_x) { error_log x.log; } } } }").unwrap_err().contains("\"error_log\" directive is not allowed here"));
}

#[test]
fn logs_are_read_plain_and_every_module_gets_one_handle_per_file() {
    use super::super::journal::{Event, Load, Phase};
    use super::super::log::{self, LogPlain, Open, TargetPlain};
    let dir = std::env::temp_dir().join(format!("twinx-logs-plain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let text = "events { }
error_log all.log;
error_log stderr info;
http {
access_log all.log;
server { listen 127.0.0.1:8080;
access_log all.log combined buffer=4k flush=1s;
access_log v_$host.log;
location / {
error_log syslog:server=127.0.0.1:5140,tag=t warn;
error_log all.log crit; } } }
stream { log_format s $remote_addr; access_log all.log s;
server { listen 127.0.0.1:9000; return a; }
server { listen 127.0.0.1:9001; return a; error_log all.log alert; } }
mail { auth_http 127.0.0.1:80/auth;
server { listen 127.0.0.1:8025; protocol smtp; error_log all.log; }
server { listen 127.0.0.1:8026; protocol smtp; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let path = dir.join("all.log");
    for analysis in [true, false] {
        let mut notes = Vec::new();
        let read = super::super::read(&main, &dir, &crate::host::Os, analysis.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(read.error, Ok(()));
        let load = |log: usize, open: Open, line: usize| log::Load { log, open, at: format!("t.conf:{line}"), analysis };
        let addr = (!analysis).then(|| SocketAddr::from(([127, 0, 0, 1], 5140)));
        let expected = [(Phase::CycleEnd, load(0, Open::Path(path.clone()), 2)), (Phase::CycleEnd, load(1, Open::Stderr, 3)), (Phase::Directive, load(2, Open::Syslog(addr, "127.0.0.1:5140".into()), 10))];
        let loads: Vec<_> = read.journal.iter().filter_map(|e| match e { Event::Load(phase, Load::Log(l)) => Some((*phase, l)), _ => None }).collect();
        assert_eq!(loads, expected.iter().map(|(phase, l)| (*phase, l)).collect::<Vec<_>>());
        assert_eq!(read.logs.paths, HashMap::from([(path.clone(), 0)]));
        assert_eq!(read.logs.list[..2], [LogPlain { syslog: None, buffer: Some((4096, Some(Duration::from_secs(1)), None)) }, LogPlain::default()]);
        assert_eq!((read.logs.list.len(), read.logs.list[2].syslog.as_ref().map(|s| (s.tag.as_str(), s.severity))), (3, Some(("t", None))));
        assert_eq!(read.logs.main, [(0, None), (1, Some(1))]);
        assert!(matches!(read.logs.access.iter().map(|l| &l.target).collect::<Vec<_>>()[..], [TargetPlain::Log(0), TargetPlain::Log(0), TargetPlain::Path(_)]));
        assert!(read.logs.access.iter().all(|l| l.format == "combined") && read.stream_logs.access[0].target == TargetPlain::Log(0));
        assert_eq!(read.stream.iter().map(|s| s.level.error_log.clone()).collect::<Vec<_>>(), [vec![(0, 4), (1, 1)], vec![(0, 6)]]);
        assert_eq!(read.mail.iter().map(|s| s.error_log.clone()).collect::<Vec<_>>(), [vec![(0, 4)], vec![(0, 4), (1, 1)]]);
        assert!(!path.exists());
        let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(path.exists(), !analysis);
        assert_eq!((c.logs.len(), c.emerg_logs.len(), c.notice_logs.len(), c.warn_logs.len()), (1, 2, 2, 1));
        let (all, stderr) = (&c.logs[0].1, &c.emerg_logs[1]);
        let (http, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        let Target::File(access) = &http.access_log[0].target else { panic!("a literal path is a file") };
        let crate::stream_proxy::Target::File(stream) = &c.stream[0].logs[0].target else { panic!("a literal path is a file") };
        for log in [&c.emerg_logs[0], access, stream, &http.error_log[0].0, &location.error_log[1].0, &c.stream[0].error_log[0].0, &c.stream[1].error_log[0].0, &c.mail[0].error_log[0].0, &c.mail[1].error_log[0].0] { assert!(Arc::ptr_eq(log, all)) }
        for log in [&http.error_log[1].0, &c.stream[0].error_log[1].0, &c.mail[1].error_log[1].0] { assert!(Arc::ptr_eq(log, stderr)) }
        assert!([all, stderr, &location.error_log[0].0].iter().all(|l| l.file.get().is_some()));
        assert!(Arc::ptr_eq(http.access_log[0].buffer.as_ref().unwrap(), c.stream[0].logs[0].buffer.as_ref().unwrap()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_first_log_named_is_the_first_open_to_fail() {
    for (text, name, line) in [
        ("events { }\nstream {\nerror_log /nonexistent/twinx-d5/a.log;\n}\nerror_log /nonexistent/twinx-d5/b.log;", "b", 5),
        ("events { }\nstream {\nerror_log /nonexistent/twinx-d5/a.log;\n}\nhttp {\naccess_log /nonexistent/twinx-d5/b.log;\naccess_log /nonexistent/twinx-d5/a.log;\n}", "a", 3),
    ] {
        let e = build_text(text).unwrap_err();
        assert!(e.starts_with(&format!("open() \"/nonexistent/twinx-d5/{name}.log\" failed (")) && e.ends_with(&format!(" in t.conf:{line}")), "{e}");
        assert!(analyzed(text).0.is_ok());
    }
}

#[test]
fn stream_access_log_parameters_come_before_an_unknown_variable_in_the_format() {
    for (line, e) in [
        ("access_log a.log f buffer=0;", "invalid buffer size \"0\" in t.conf:2"),
        ("access_log a.log f bogus;", "invalid parameter \"bogus\" in t.conf:2"),
        ("access_log a.log f flush=1s;", "no buffer is defined for access_log \"a.log\" in t.conf:2"),
        ("access_log $remote_addr.log f buffer=4k;", "buffered logs cannot have variables in name in t.conf:2"),
        ("access_log syslog:server=127.0.0.1 F buffer=4k;", "logs to syslog cannot be buffered in t.conf:2"),
        ("access_log a.log;", "log format is not specified in t.conf:2"),
        ("access_log a.log g buffer=0;", "unknown log format \"g\" in t.conf:2"),
        ("access_log off x;", "invalid parameter \"x\" in t.conf:2"),
    ] {
        let text = format!("stream {{ log_format f $nosuch; server {{ listen 127.0.0.1:9000; return a;\n{line}\n}} }}");
        assert_eq!(build_text(&text).unwrap_err(), e);
        assert_eq!(analyzed(&text).0.unwrap_err(), e);
    }
    assert_eq!(build_text("stream { log_format f $nosuch; server { listen 127.0.0.1:9000; return a;\naccess_log a.log f;\n} }").unwrap_err(), "unknown \"nosuch\" variable");
}
