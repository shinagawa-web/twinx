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
    for (params, e) in [("", "no syslog server specified"), ("server=a,b", "unknown syslog parameter \"b\""), ("server=a,facility=x", "unknown syslog facility \"x\""), ("server=a,severity=x", "unknown syslog severity \"x\""), ("server=a,tag=a-b", "syslog \"tag\" only allows alphanumeric characters and underscore"), (&format!("server=a,tag={}", "a".repeat(33)), "syslog \"tag\" length exceeds 32"), ("server=host.invalid", "host not found in syslog server \"host.invalid\"")] {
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
    let buffer = |i: usize| logs[i].buffer.as_ref().and_then(|b| b.get()).cloned();
    assert!(buffer(0).is_some_and(|b| Arc::ptr_eq(&b, &buffer(1).unwrap()) && Arc::ptr_eq(&b, &buffer(2).unwrap())));
    assert!(buffer(3).is_none());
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
    let text = "http { log_format f $uri; access_log logs/$host.log f if=$arg_a; access_log off; server { listen 127.0.0.1:8080; } }";
    let (a, b) = (build_text(text).unwrap(), build_text(text).unwrap());
    let logs = &a.servers[0].level.access_log;
    assert_eq!(logs.len(), 1);
    assert!(matches!(logs[0].target, crate::log::Target::Path(_)) && logs[0].condition.is_some());
    assert_eq!(format!("{logs:?}"), format!("{:?}", b.servers[0].level.access_log));
    assert!(build_text("http { access_log off; server { listen 127.0.0.1:8080; } }").unwrap().servers[0].level.access_log.is_empty());
    assert!(build_text("http { access_log logs/a.log nope; }").unwrap_err().contains("unknown log format \"nope\" in t.conf:1"));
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
