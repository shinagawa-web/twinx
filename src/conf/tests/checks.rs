use super::*;
use twinx_engine::directive_checks::NOT_BUILT;

#[test]
fn directives_nginx_allows_in_more_places() {
    let c = build_text("http { server { listen 127.0.0.1:8080; location / { limit_except GET { access_log /dev/null; } if ($uri) { post_action /x; } } } }").unwrap();
    let level = &c.servers[0].locations[0].level;
    assert!(level.limit_except.as_ref().is_some_and(|(_, l, _)| l.access_log.len() == 1));
    let Some(Op::If(_, _, inner, _)) = level.script.first() else { panic!("no if") };
    assert_eq!(inner.post_action.as_deref(), Some("/x"));
    assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver 127.0.0.1; resolver_timeout 5s; } }").is_ok());
    assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver_timeout x; } }").is_err());
    assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver no-such-host.invalid; } }").is_err());
}

#[test]
fn directives_given_twice() {
    let again = |d: &str| format!("\"{d}\" directive is duplicate in t.conf:2");
    for (conf, want) in [
        ("daemon on;\ndaemon on;", again("daemon")),
        ("events { }\nevents { }", again("events")),
        ("http { }\nhttp { }", again("http")),
        ("http { gzip on;\ngzip off; }", again("gzip")),
        ("http { server { http2 on;\nhttp2 x; } }", again("http2")),
        ("ssl_object_cache_inheritable on;\nssl_object_cache_inheritable x;", again("ssl_object_cache_inheritable")),
        ("http { proxy_cookie_path off;\nproxy_cookie_path x; }", again("proxy_cookie_path")),
        ("http { proxy_redirect off;\nproxy_redirect default; }", again("proxy_redirect")),
        ("http { server { location / { proxy_pass http://127.0.0.1:1;\nproxy_pass http://$host; } } }", again("proxy_pass")),
        ("http { server { location / { limit_except GET { }\nlimit_except PUT { } } } }", again("limit_except")),
        ("http { server { location / { if ($uri) { root /a;\nroot /b; } } } }", again("root")),
        ("http { server { location / { root /a;\nalias /b; } } }", "\"alias\" directive is duplicate, \"root\" directive was specified earlier in t.conf:2".into()),
        ("http { server { location / { alias /a;\nroot /b; } } }", "\"root\" directive is duplicate, \"alias\" directive was specified earlier in t.conf:2".into()),
        ("http { upstream u { server 127.0.0.1:1; keepalive 1;\nkeepalive 1; } }", again("keepalive")),
        ("http { upstream u { server 127.0.0.1:1; }\nupstream U { server 127.0.0.1:1; } }", "duplicate upstream \"U\" in t.conf:2".into()),
        ("http { log_format a x;\nlog_format a y; }", "duplicate \"log_format\" name \"a\" in t.conf:2".into()),
        ("http { log_format combined x; }", "duplicate \"log_format\" name \"combined\" in t.conf:1".into()),
        ("http { server { listen 8080;\nlisten 0.0.0.0:8080 ssl; } }", "a duplicate listen 0.0.0.0:8080 in t.conf:2".into()),
        ("http { server { location /a { }\nlocation ^~ /a { } } }", "duplicate location \"/a\" in t.conf:2".into()),
        ("http { server { location / { location = /a { }\nlocation = /a { } } } }", "duplicate location \"/a\" in t.conf:2".into()),
    ] {
        assert_eq!(build_text(conf).err(), Some(want), "{conf}");
    }
    for conf in [
        "http { gzip on; root /a; server { gzip on; root /a; location / { gzip on; root /a; if ($uri) { gzip on; root /a; } if ($uri) { gzip on; } } } server { gzip on; } }",
        "http { index a; index a; server { listen 8080; listen 8081; location / { } location = / { } location ~ a { } location ~ a { } location @a { } location @a { } } }",
        "http { server { listen 8080; location /a { location /a { } } } server { listen 8080; location /a { } } }",
    ] {
        assert!(build_text(conf).is_ok(), "{conf}");
    }
    let conf = "http { server { listen 8080; listen 8080 quic; } }";
    assert!(analyzed_text(conf).0.is_ok(), "{conf}");
    assert!(REPEATED.iter().all(|r| directives().any(|d| d.0 == *r)));
}

#[test]
fn refuses_what_nginx_refuses() {
    let http = |conf: &str| build_text(&format!("http {{ {conf} server {{ listen 127.0.0.1:8080; }} }}")).err();
    let server = |conf: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {conf} }} }}")).err();
    let refused = |e: Option<String>, want: &str| assert_eq!(e.as_deref(), Some(format!("{want} in t.conf:1").as_str()));
    let dir = std::env::temp_dir();
    assert_eq!(build(&parse("http { }", Path::new("t.conf")).unwrap(), &dir).unwrap_err(), "no \"events\" section in configuration");
    refused(http("upstream u { }"), "no servers are inside upstream");
    refused(http("upstream u { server 127.0.0.1:8081 backup; }"), "no servers in upstream \"u\"");
    refused(http("upstream u { server 127.0.0.1:8081 weight=0; }"), "invalid parameter \"weight=0\"");
    refused(http("upstream u { server 127.0.0.1:0; }"), "invalid port in upstream \"127.0.0.1:0\"");
    refused(http("error_page 404 =x /a;"), "invalid value \"=x\"");
    refused(http("error_page 499 /a;"), "invalid value \"499\"");
    refused(http("server { listen 127.0.0.1:8080 default_server; } server { listen 127.0.0.1:8080 default; }"), "a duplicate default server for 127.0.0.1:8080");
    refused(http("server { listen 127.0.0.1:8080 backlog=10; } server { listen 127.0.0.1:8080 reuseport; }"), "duplicate listen options for 127.0.0.1:8080");
    refused(http("server { listen 127.0.0.1:0; }"), "invalid port in \"127.0.0.1:0\" of the \"listen\" directive");
    refused(http("server { listen 127.0.0.1:8080 nosuch; }"), "invalid parameter \"nosuch\"");
    refused(http("server { listen 127.0.0.1:8080 backlog; }"), "invalid parameter \"backlog\"");
    refused(http("keepalive_timeout 30s1m;"), "\"keepalive_timeout\" directive invalid value");
    refused(http("add_header X-A b c;"), "invalid parameter \"c\"");
    refused(server("server_name ~;"), "empty regex in server name \"~\"");
    refused(server("server_name *a;"), "server name \"*a\" is invalid");
    refused(server("location /a { location /b { } }"), "location \"/b\" is outside location \"/a\"");
    refused(server("location = /a { location /a/b { } }"), "location \"/a/b\" cannot be inside the exact location \"/a\"");
    refused(server("location @a { location /b { } }"), "location \"/b\" cannot be inside the named location \"@a\"");
    refused(server("location /a { location @b { } }"), "named location \"@b\" can be on the server level only");
    refused(server("rewrite ^ \"\";"), "empty replacement");
    refused(server("location / { internal; internal; }"), "\"internal\" directive is duplicate");
    refused(server("location / { internal on; }"), "invalid number of arguments in \"internal\" directive");
    refused(server("internal;"), "\"internal\" directive is not allowed here");
    refused(server("location / { if ($uri) { internal; } }"), "\"internal\" directive is not allowed here");
    refused(server("location / { proxy_pass http://127.0.0.1:0; }"), "invalid port in upstream \"127.0.0.1:0\"");
    let uri = "\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block";
    refused(server("location / { limit_except GET { proxy_pass http://127.0.0.1:8081/a; } }"), uri);
    refused(server("location / { if ($uri) { proxy_pass http://127.0.0.1:8081/a; } }"), uri);
    refused(server("location ~ /a { proxy_pass http://127.0.0.1:8081/; }"), uri);
    assert!(http("upstream u { server 127.0.0.1:8081 down; } error_page 404 /a; error_page 404 /b;").is_none());
    assert!(server("server_name a a *.b c.*; location ~ ^/a { location ~ y { } location ^/a/x { } } location ~ ^/a { } location @a { } location @a { proxy_pass http://127.0.0.1:8081; } location /b { location /bc { } } location /p { proxy_pass http://127.0.0.1:8081/p; }").is_none());
    assert!(http("ssl_reject_handshake on; server { listen 127.0.0.1:8080 default_server backlog=10 ssl http2 deferred; } server { listen 127.0.0.1:8080; }").is_none());
}

#[test]
fn errors() {
    assert_eq!(build_text("nope;").unwrap_err(), "unknown directive \"nope\" in t.conf:1");
    let e = build_text("http { server { location / {\ncontent_by_lua_block { ngx.say('}') } } } }").unwrap_err();
    assert_eq!(e, "unknown directive \"content_by_lua_block\" in t.conf:2");
    assert_eq!(build_text("listen 80;").unwrap_err(), "\"listen\" directive is not allowed here in t.conf:1");
    assert_eq!(build_text("http;").unwrap_err(), "directive \"http\" has no opening \"{\" in t.conf:1");
    assert_eq!(build_text("pid;").unwrap_err(), "invalid number of arguments in \"pid\" directive in t.conf:1");
    let e = build_text("http { server { return x; } }").unwrap_err();
    assert_eq!(e, "invalid return code \"x\" in t.conf:1");
    let e = build_text("http { server { location / { proxy_pass ftp://x; } } }").unwrap_err();
    assert_eq!(e, "invalid URL prefix in t.conf:1");
    let e = build_text("http { server { listen 80; } upstream u { listen 80; } }").unwrap_err();
    assert_eq!(e, "\"listen\" directive is not allowed here in t.conf:1");
    let e = build_text("http { server { set limit_rate 1; } }").unwrap_err();
    assert_eq!(e, "invalid variable name \"limit_rate\" in t.conf:1");
    let e = build_text("http { server { set $remote_addr 1; } }").unwrap_err();
    assert_eq!(e, "the duplicate \"remote_addr\" variable in t.conf:1");
    let e = build_text("http { access_log a.log nope; }").unwrap_err();
    assert_eq!(e, "unknown log format \"nope\" in t.conf:1");
    let e = build_text("http { server { access_log a.log m; } log_format m $uri; }").unwrap_err();
    assert_eq!(e, "unknown log format \"m\" in t.conf:1");
    let e = build_text("stream { server { listen 127.0.0.1:9000; return a; access_log a.log m; } log_format m $status; }").unwrap_err();
    assert_eq!(e, "unknown log format \"m\" in t.conf:1");
    let e = build_text("http { server { location / { limit_except GET NOPE { } } } }").unwrap_err();
    assert_eq!(e, "invalid method \"NOPE\" in t.conf:1");
}

#[test]
fn directives_the_reference_nginx_is_not_built_with_are_unknown() {
    for name in NOT_BUILT {
        let (built, notes) = analyzed(&format!("{name} a b c d;\nevents {{ }}\nhttp {{ server {{ listen 127.0.0.1:8080; }} }}"));
        assert!(built.is_ok(), "{name}: {built:?}");
        assert_eq!(notes, [format!("t.conf:1: unknown directive \"{name}\"")]);
        assert_eq!(build_text(&format!("{name} a;\nevents {{ }}")).unwrap_err(), format!("unknown directive \"{name}\" in t.conf:1"));
    }
    assert_eq!(build_text("http { server { location / { perl Mod::handler; } } }").unwrap_err(), "unknown directive \"perl\" in t.conf:1");
    for (text, name) in [
        ("events { }\nhttp {\nperl_modules perl/lib;\nserver { listen 8080; }\n}", "perl_modules"),
        ("events { }\nhttp {\nperl_require hello.pm;\nserver { listen 8080; }\n}", "perl_require"),
        ("events { }\nhttp {\nperl_set $msie6 'sub { return \"\"; }';\nserver { listen 8080; location / { return 200 \"$msie6\"; } }\n}", "perl_set"),
    ] {
        assert_eq!(build_text(text).unwrap_err(), format!("unknown directive \"{name}\" in t.conf:3"));
    }
    assert_eq!(build_text("events { kqueue_events 512; }").unwrap_err(), "unknown directive \"kqueue_events\" in t.conf:1");
}

#[test]
fn directives_that_need_what_twinx_lacks_say_what_it_lacks() {
    let cases = [
        ("http { server { location / { xslt_stylesheet a.xslt; } } }", "xslt_stylesheet", "libxslt"),
        ("http { xslt_types text/xml; }", "xslt_types", "libxslt"),
        ("http { xml_entities a.dtd; }", "xml_entities", "libxslt"),
        ("http { server { location / { image_filter resize 10 10; } } }", "image_filter", "libgd"),
        ("http { image_filter_jpeg_quality 75; }", "image_filter_jpeg_quality", "libgd"),
        ("ssl_engine pkcs11;", "ssl_engine", "an OpenSSL ENGINE"),
    ];
    for (text, name, needs) in cases {
        let message = format!("\"{name}\" directive is not supported by twinx: it needs {needs}");
        assert_eq!(build_text(text).unwrap_err(), format!("{message} in t.conf:1"));
        let (built, notes) = analyzed(text);
        assert!(built.is_ok(), "{name}: {built:?}");
        assert_eq!(notes, [format!("t.conf:1: {message}")]);
    }
    assert_eq!(analyzed("http { ssl_engine x; }").0.unwrap_err(), "\"ssl_engine\" directive is not allowed here in t.conf:1");
}

#[test]
fn a_wrong_argument_count_is_refused_as_nginx_refuses_it() {
    let refused = |text: &str| analyzed(text).0.unwrap_err();
    let invalid = |name: &str, line: usize| format!("invalid number of arguments in \"{name}\" directive in t.conf:{line}");
    assert_eq!(refused("events { }\nhttp {\naio;\n}"), invalid("aio", 3));
    assert_eq!(refused("events { }\nhttp {\naio on off;\n}"), invalid("aio", 3));
    assert_eq!(refused("events { accept_mutex; }"), invalid("accept_mutex", 1));
    assert_eq!(refused("events { accept_mutex on off; }"), invalid("accept_mutex", 1));
    assert_eq!(refused("env;\nevents { }"), invalid("env", 1));
    assert_eq!(refused("events { debug_connection; }"), invalid("debug_connection", 1));
    assert_eq!(refused("events { debug_connection 127.0.0.1 ::1; }"), invalid("debug_connection", 1));
    assert_eq!(refused("env A B;\nevents { }"), invalid("env", 1));
    assert_eq!(refused("events { } http { gzip_buffers 4; }"), invalid("gzip_buffers", 1));
    assert_eq!(refused("events { } http { gzip_no_buffer on off; }"), invalid("gzip_no_buffer", 1));
    assert!(refused("events { } http { gzip_no_buffer yes; }").contains("it must be \"on\" or \"off\""));
    assert!(analyzed("events { } http { server { location / { gzip_no_buffer on; } } }").0.is_ok());
    assert_eq!(refused("events { } http { gunzip_buffers 4; }"), invalid("gunzip_buffers", 1));
    assert_eq!(refused("events { } http { gzip_window 1000; }"), "\"gzip_window\" directive must be 512, 1k, 2k, 4k, 8k, 16k, or 32k in t.conf:1");
    assert_eq!(refused("events { } http { gzip_hash 256; }"), "\"gzip_hash\" directive must be 512, 1k, 2k, 4k, 8k, 16k, 32k, 64k, or 128k in t.conf:1");
    assert_eq!(refused("events { } http { postpone_gzipping x; }"), "\"postpone_gzipping\" directive invalid value in t.conf:1");
    let c = build_text("http { gzip_window 512; server { listen 127.0.0.1:8080; gzip_hash 128k; location / { } location /d/ { gzip_window 32k; gzip_hash 1k; gunzip_buffers 2 1k; postpone_gzipping 0; } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.gzip_deflate(), (1, 9, 9));
    assert_eq!(c.servers[0].locations[1].level.gzip_deflate(), (1, 15, 2));
    assert_eq!(Level::default().gzip_deflate(), (1, 15, 8));
    assert_eq!(refused("events { } http { gzip_buffers 4 8k 1; }"), invalid("gzip_buffers", 1));
    assert_eq!(refused("events { } http { open_file_cache max=1 inactive=1s 1; }"), invalid("open_file_cache", 1));
    assert_eq!(refused("events { } http { server { location / { satisfy; } } }"), invalid("satisfy", 1));
    assert_eq!(refused("events { } http { server { location / { satisfy any all; } } }"), invalid("satisfy", 1));
    assert_eq!(refused("events { } http { types_hash_max_size; }"), invalid("types_hash_max_size", 1));
    assert_eq!(refused("events { } http { gzip_proxied; }"), invalid("gzip_proxied", 1));
    assert_eq!(refused("events { } http { keepalive_disable msie6 safari none; }"), invalid("keepalive_disable", 1));
    assert_eq!(build_text("http { server { location / { satisfy; } } }").unwrap_err(), invalid("satisfy", 1));
    assert_eq!(build_text("http { gzip_proxied; }").unwrap_err(), invalid("gzip_proxied", 1));
    assert_eq!(build_text("http { server { break 1; } }").unwrap_err(), invalid("break", 1));
    let (built, _) = analyzed("events { accept_mutex on; }\nenv A;\nhttp {\naio on;\nread_ahead 0;\nkeepalive_disable msie6 safari;\nmap $uri $argc_count_map { default 1; }\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nindex a b c;\nsatisfy any;\nopen_file_cache max=1 inactive=1s;\n}\n}\n}");
    assert!(built.is_ok(), "{built:?}");
    let (built, _) = analyzed("events { } http { log_format f '$uri' '$host' '$status'; server { listen 127.0.0.1:8080; location / { proxy_set_header A b; } } }");
    assert!(built.is_ok(), "{built:?}");
}

#[test]
fn the_engine_table_of_twinx_directives_is_the_spec_table() {
    use super::super::{EVENTS, HTTP, LIF, LMT, LOC, MAIL, MAIN, MSRV, SIF, SRV, SSRV, STREAM, SUPS, UPS, directives, engine_context};
    let bits = [MAIN, EVENTS, HTTP, SRV, LOC, UPS, LIF, SIF, LMT, MAIL, MSRV, STREAM, SSRV, SUPS];
    let specs: Vec<_> = directives()
        .map(|&(name, ctx, min, max, block)| (name, bits.iter().filter(|&&b| ctx & b != 0).filter_map(|&b| engine_context(b)).collect::<Vec<_>>(), min, max, block))
        .collect();
    let engine: Vec<_> = twinx_engine::twinx_directives::TWINX_DIRECTIVES.iter().map(|&(name, ctx, min, max, block)| (name, ctx.to_vec(), min, max, block)).collect();
    assert_eq!(specs, engine);
}

fn string_literals(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = source.chars();
    while let Some(c) = chars.next() {
        if c != '"' { continue }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some('\n') => while chars.clone().next().is_some_and(char::is_whitespace) { chars.next(); },
                    Some(e) => s.push(e),
                    None => {}
                },
                c => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

fn directive_level(error: &str) -> bool {
    ["directive is not allowed here", "invalid number of arguments in \"", "unknown directive \"", "has no opening \"{\"", "is not terminated by \";\"", "directive is not implemented by twinx", "directive is not supported by twinx"].iter().any(|m| error.contains(m))
}

#[test]
fn the_engine_check_gives_the_directive_level_error_and_unread_directive_notes_of_twinx_check_for_the_analysis_configs() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id())).join("engine-check");
    let mut compared = 0;
    for text in string_literals(include_str!("analysis.rs")) {
        if !text.contains(';') || text.contains("{{") || text.contains("}}") { continue }
        let text = if text.contains("events") { text } else { format!("events {{ }} {text}") };
        let file = Path::new("t.conf");
        let mut read = crate::config::Notes::taking();
        let Ok(parsed) = crate::config::read_noting(&text, file, Path::new(""), &crate::disk::Disk, &mut read) else { continue };
        let engine = twinx_engine::check::check(&parsed.directives);
        let (built, notes) = analyze(&parsed.directives, &dir, &crate::host::Os, read.into_vec());
        let error = built.err().map(|r| r.error);
        let notes: Vec<(String, String)> = notes.into_iter().map(|n| (n.at, n.what)).collect();
        let mut rest = notes.iter();
        for n in &engine.notes {
            assert!(rest.any(|m| m == n), "{text:?}: engine note {n:?} is not among {notes:?}");
        }
        match (&engine.error, &error) {
            (Some(e), None) => panic!("{text:?}: engine refuses with {e:?}, twinx check does not"),
            (Some(e), Some(c)) => assert!(c == e || !directive_level(c), "{text:?}: engine {e:?}, twinx check {c:?}"),
            (None, _) => {}
        }
        compared += 1;
    }
    assert!(compared > 20, "{compared}");
}

#[test]
fn an_unknown_directive_is_named_as_nginx_does_in_every_block() {
    for text in ["http {\nnosuch 1; }", "http { upstream u { server 127.0.0.1:1;\nnosuch 1; } }", "http { server { listen 127.0.0.1:8080;\nnosuch 1; } }", "stream {\nnosuch 1; }", "stream { upstream u { server 127.0.0.1:1;\nnosuch 1; } }", "stream { server { listen 127.0.0.1:9000; return a;\nnosuch 1; } }", "mail {\nnosuch 1; }", "mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8143; protocol imap;\nnosuch 1; } }"] {
        assert_eq!(build_text(text).unwrap_err(), "unknown directive \"nosuch\" in t.conf:2", "{text}");
    }
    let (built, notes) = analyzed("stream { upstream u { server 127.0.0.1:1;\nnosuch 1; } }");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, ["t.conf:2: unknown directive \"nosuch\", perhaps from a third-party module"]);
}

fn confs(text: &str) -> Vec<String> {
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
    found
}

fn expanded(conf: &str, dir: &Path) -> String {
    let mut out = String::new();
    let mut parts = conf.split("%%");
    out.push_str(parts.next().unwrap_or_default());
    while let Some(name) = parts.next() {
        if name == "TESTDIR" { out.push_str(&dir.display().to_string()) }
        if let Some(port) = name.strip_prefix("PORT_") { out.push_str(port.trim_end_matches("_UDP")) }
        out.push_str(parts.next().unwrap_or_default());
    }
    out
}

#[test]
fn a_check_leaves_no_memory_file_descriptor_or_thread() {
    const CHILD: &str = "TWINX_TEST_CHECK_LEAVES_NOTHING";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(module_path!(), "::a_check_leaves_no_memory_file_descriptor_or_thread").split_once("::").unwrap().1;
        let out = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", name, "--test-threads=1"]).env(CHILD, "1").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}{}", String::from_utf8_lossy(&out.stderr));
        return
    }
    let dir = std::env::temp_dir().join(format!("twinx-leaves-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let left = || {
        let names = |of: &Path| { let mut names: Vec<_> = std::fs::read_dir(of).unwrap().map(|e| e.unwrap().file_name()).collect(); names.sort(); names };
        let shared = std::fs::read_to_string("/proc/self/maps").unwrap().lines().filter(|l| l.split(' ').nth(1).is_some_and(|p| p.ends_with('s'))).count();
        (shared, names(Path::new("/proc/self/fd")).len(), names(Path::new("/proc/self/task")), names(&dir))
    };
    let zones = "ssl_ocsp_cache shared:o:1m; ssl_session_cache shared:s:1m; limit_req_zone $uri zone=l:1m rate=1r/s; limit_conn_zone $uri zone=n:1m; proxy_cache_path cache keys_zone=k:1m; open_file_cache max=10;";
    let text = |end: &str| format!("error_log e.log; pid p.pid; thread_pool t threads=2; events {{ }} http {{ {zones} access_log a.log combined buffer=4k flush=1s; resolver 127.0.0.1:5353; upstream u {{ zone u 1m; server 127.0.0.1:1; }} server {{ listen 127.0.0.1:8080; location / {{ proxy_pass https://u; proxy_cache k; }} }} {end} }} stream {{ limit_conn_zone $remote_addr zone=l:1m; server {{ listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_ssl on; }} }}");
    let before = left();
    for (end, error) in [("", None), ("log_not_found bogus;", Some("invalid value \"bogus\"")), ("limit_req_zone $uri zone=huge:1000000000m rate=1r/s;", Some("mmap("))] {
        let main = parse(&text(end), Path::new("t.conf")).unwrap();
        let refused = check(&main, &dir, &crate::host::Os, Vec::new()).0.err().map(|r| r.error);
        assert!(match error { None => refused.is_none(), Some(e) => refused.as_ref().is_some_and(|r| r.starts_with(e)) }, "{refused:?}");
        assert_eq!(left(), before);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

struct Page;

impl Host for Page {
    fn asks_system(&self) -> bool { false }
    fn only_checks(&self) -> bool { true }
    fn root(&self) -> bool { crate::host::Os.root() }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { crate::host::Os.page_size() }
    fn cacheline(&self) -> u64 { crate::host::Os.cacheline() }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn group(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn addrinfo(&self, _: &str) -> Vec<IpAddr> { Vec::new() }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { twinx_engine::host::sized_only(size) }
    fn files(&self) -> &dyn crate::config::Files { &NoFiles }
}

struct NoFiles;

impl crate::config::Files for NoFiles {
    fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>("not given".into()) }
    fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> { Err(crate::config::Unread::NotGiven) }
    fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { None }
}

#[derive(Default)]
struct Tally {
    accepted: usize,
    refused: usize,
    unreplayed: Vec<String>,
    same: usize,
    looked: usize,
    unlike: Vec<String>,
    explained: usize,
    located: usize,
    unexplained: Vec<String>,
}

impl Tally {
    fn add(&mut self, other: Tally) {
        self.accepted += other.accepted;
        self.refused += other.refused;
        self.unreplayed.extend(other.unreplayed);
        self.same += other.same;
        self.looked += other.looked;
        self.unlike.extend(other.unlike);
        self.explained += other.explained;
        self.located += other.located;
        self.unexplained.extend(other.unexplained);
    }
}

fn page_chooses_as_explained(accepted: &twinx_engine::conf::Accepted, path: &Path, conf: &str, tally: &mut Tally) {
    let Some(port) = accepted.config.servers.iter().flat_map(|s| &s.listen).find_map(|a| match a { twinx_engine::addr::Socket::Inet(a) => Some(a.port()), _ => None }) else { return };
    let within = accepted.config.servers.iter().flat_map(|s| &s.locations).map(|l| l.path.as_str()).find(|p| p.len() > 1 && p.starts_with('/') && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'/')).unwrap_or("/a");
    for (host, method, target) in [("localhost", "GET", "/"), ("127.0.0.1", "GET", "/a//../x.php?a"), ("www.example.com", "POST", within), ("a", "GET", within.trim_end_matches('/')), ("b", "GET", "/../x")] {
        let target = if target.is_empty() { "/" } else { target };
        let authority = format!("{host}:{port}");
        let line = crate::explain::explain(&accepted, &crate::explain::Ask { method: method.into(), url: format!("http://{authority}{target}"), headers: Vec::new(), sni: None, version: "HTTP/1.1", unix: None, client: None })
            .map(|lines| (lines[0].split(' ').nth(1).unwrap_or_default().to_string(), lines.iter().find(|l| l.starts_with("location ")).cloned().unwrap_or_default()));
        let ask = twinx_engine::explain::Ask { method: method.into(), host: host.into(), authority, port, target: target.into(), headers: Vec::new(), bare: Vec::new(), version: "HTTP/1.1".into(), host_header: true, unix: None, files: None, sni: None, resumed_hostname: None, client: None };
        let page = twinx_engine::explain::choose(&accepted.config, &ask).and_then(|c| c.map_err(|status| format!("the request is answered with status {status}")))
            .map(|c| (c.server.at.clone(), c.location.map_or("location none".to_string(), |l| format!("location {} {}", l.at, l.args.join(" ")))));
        if line == page { tally.explained += 1; tally.located += usize::from(page.is_ok_and(|p| p.1 != "location none")) } else { tally.unexplained.push(format!("{} {method} {host} {target}\n{line:?}\n{page:?}\n{conf}", path.display())) }
    }
}

fn page_answers_as(os: &Answer, page: Answer, path: &Path, conf: &str, tally: &mut Tally) {
    let system = |e: &str| ["GeoIP_open(", "dlopen(", "open(", "host not found in ", "getpwnam(", "getgrnam("].iter().any(|s| e.starts_with(s));
    let kept = |notes: &[crate::config::Note]| notes.iter().filter(|n| !n.what.starts_with("not checked: ") && !system(&n.what)).cloned().collect::<Vec<_>>();
    let (os, page) = ((&os.0, kept(&os.1)), (&page.0, kept(&page.1)));
    if os == page { tally.same += 1 } else if os.0.as_ref().is_err_and(|r| system(&r.error)) { tally.looked += 1 } else { tally.unlike.push(format!("{}\n{os:?}\n{page:?}\n{conf}", path.display())) }
}

fn tallied(path: &Path, dir: &Path, tally: &mut Tally) {
    let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
    for conf in confs(&text).iter().filter(|c| c.contains("events")) {
        let mut notes = crate::config::Notes::taking();
        let Ok(parsed) = crate::config::read_noting(&expanded(conf, dir), path, dir, &crate::disk::Disk, &mut notes) else { continue };
        let (main, notes) = (&parsed.directives, notes.into_vec());
        let same = std::panic::AssertUnwindSafe(|| {
            let mut replayed = notes.clone();
            let mut read = read(main, dir, &crate::host::Os, Some(&mut replayed));
            let os = check(main, dir, &crate::host::Os, notes.clone());
            page_answers_as(&os, check(main, dir, &Page, notes), path, conf, tally);
            if os.0.is_ok() && let Ok(r) = read {
                let accepted = twinx_engine::conf::Accepted { config: r.config, passes: r.passes, stream: Vec::new(), stream_maps: Default::default(), mail: Vec::new() };
                page_chooses_as_explained(&accepted, path, conf, tally);
                read = Ok(Read { config: accepted.config, passes: accepted.passes, ..r });
            }
            replays_as(&os, main, read, replayed)
        });
        match std::panic::catch_unwind(same) {
            Ok(true) => tally.accepted += 1,
            Ok(false) => tally.refused += 1,
            Err(_) => tally.unreplayed.push(format!("{}: {conf}", path.display())),
        }
    }
}

#[test]
fn every_configuration_of_the_test_files_is_checked_as_it_replays_and_as_a_page_answers_and_explains() {
    let dir = analysis_dir("test-files");
    std::fs::create_dir_all(&dir).unwrap();
    let files: Vec<PathBuf> = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/harness/nginx-tests/extra")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "t")).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let take = || {
        let mut tally = Tally::default();
        while let Some(path) = files.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) { tallied(path, &dir, &mut tally) }
        tally
    };
    let mut all = Tally::default();
    std::thread::scope(|s| {
        let running: Vec<_> = (0..3).map(|_| s.spawn(take)).collect();
        for r in running { all.add(r.join().unwrap()) }
    });
    let Tally { accepted, refused, unreplayed, same, looked, unlike, explained, located, unexplained } = all;
    let first = |failed: &[String]| failed.iter().take(10).cloned().collect::<Vec<_>>().join("\n");
    println!("{accepted} accepted, {refused} refused; {same} same on a page, {looked} looked up; {explained} requests explained the same, {located} with a location");
    assert!(unreplayed.is_empty(), "{} do not replay\n{}", unreplayed.len(), unreplayed.join("\n"));
    assert!(unlike.is_empty(), "{} differ on a page\n{}", unlike.len(), first(&unlike));
    assert!(unexplained.is_empty(), "{} are explained differently\n{}", unexplained.len(), first(&unexplained));
    assert!(accepted > 2000 && refused > 50, "{accepted} accepted, {refused} refused");
    assert!(same > 2000 && looked < 100, "{same} same, {looked} looked up");
    assert!(explained > 5000 && located > 2500, "{explained} same, {located} with a location");
}

#[test]
fn repeated_directives_keep_every_line() {
    let read = |lines: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ {lines} }} }} }}")).map(|c| c.servers[0].locations[0].level.clone()).unwrap();
    let l = read("gzip_types text/css; gzip_types text/xml; gzip_proxied expired; gzip_proxied auth; gzip_disable a; gzip_disable b; ssi_types a/a; ssi_types b/b; addition_types a/a; addition_types b/b; sub_filter_types a/a; sub_filter_types b/b; charset_types a/a; charset_types b/b;");
    assert_eq!(l.gzip_types, ["text/css", "text/xml"]);
    assert_eq!(l.gzip_proxied, read("gzip_proxied expired auth;").gzip_proxied);
    assert_eq!(l.gzip_disable.len(), 2);
    for types in [&l.ssi_types, &l.addition_types, &l.sub_filter_types, l.charset_types.as_ref().unwrap()] { assert_eq!(*types, ["a/a", "b/b"]); }
    let l = read("proxy_cache_methods POST; proxy_cache_methods GET; fastcgi_cache_methods POST; fastcgi_cache_methods GET; scgi_cache_methods POST; scgi_cache_methods GET; uwsgi_cache_methods POST; uwsgi_cache_methods GET;");
    assert_eq!([l.proxy_cache_post, l.fastcgi_cache_post, l.scgi_cache_post, l.uwsgi_cache_post], [true; 4]);
    let l = read("proxy_cache_use_stale error; proxy_cache_use_stale timeout; fastcgi_cache_use_stale error; fastcgi_cache_use_stale timeout; scgi_cache_use_stale error; scgi_cache_use_stale timeout; uwsgi_cache_use_stale error; uwsgi_cache_use_stale timeout;");
    for stale in [&l.proxy_cache_use_stale, &l.fastcgi_cache_use_stale, &l.scgi_cache_use_stale, &l.uwsgi_cache_use_stale] { assert_eq!(*stale, ["error", "timeout"]); }
    let l = read("proxy_next_upstream error; proxy_next_upstream timeout; uwsgi_next_upstream error; uwsgi_next_upstream timeout; fastcgi_next_upstream off; fastcgi_next_upstream error; index a; index b; dav_methods PUT; dav_methods DELETE; userid_flags secure; userid_flags httponly;");
    assert_eq!((l.proxy_next_upstream, l.uwsgi_next_upstream.0, l.fastcgi_next_upstream.len(), l.index.len()), (vec!["error".to_string(), "timeout".into()], vec!["error".to_string(), "timeout".into()], 0, 2));
    assert_eq!(l.dav_methods, read("dav_methods PUT DELETE;").dav_methods);
    assert!(l.userid.secure && l.userid.httponly);
    let l = read("valid_referers none; valid_referers blocked; valid_referers a.com;");
    assert!(l.referers.is_some_and(|r| r.none && r.blocked));
    read("grpc_set_header A a; grpc_set_header B b; stub_status; stub_status; empty_gif; empty_gif; flv; flv; mp4; mp4;");
    assert!(build_text("http { upstream u { server 127.0.0.1:1; random two; random; zone a 1m; zone b 1m; } }").is_ok());
}

#[test]
fn directives_repeated_only_in_http() {
    for (conf, name) in [
        ("stream { proxy_next_upstream on; proxy_next_upstream on; }", "proxy_next_upstream"),
        ("stream { server { listen 127.0.0.1:9000; return a; return b; } }", "return"),
        ("mail { server_name a; server_name b; }", "server_name"),
        ("stream { upstream u { server 127.0.0.1:1; resolver 127.0.0.1; resolver 127.0.0.1; } }", "resolver"),
    ] {
        assert_eq!(build_text(conf).unwrap_err(), format!("\"{name}\" directive is duplicate in t.conf:1"));
    }
}

#[test]
fn ports_that_are_not_numbers() {
    for port in ["x", "0", "70000"] {
        let a = format!("127.0.0.1:{port}");
        for pass in ["grpc_pass ", "fastcgi_pass ", "scgi_pass ", "uwsgi_pass ", "memcached_pass ", "proxy_pass http://", "grpc_pass grpcs://"] {
            assert_eq!(build_text(&format!("http {{ server {{ location / {{ {pass}{a}; }} }} }}")).unwrap_err(), format!("invalid port in upstream \"{a}\" in t.conf:1"));
        }
        for (conf, what) in [
            (format!("http {{ upstream u {{ server {a}; }} }}"), format!("upstream \"{a}\"")),
            (format!("stream {{ upstream u {{ server {a}; }} }}"), format!("upstream \"{a}\"")),
            (format!("stream {{ server {{ listen 127.0.0.1:9000; proxy_pass {a}; }} }}"), format!("upstream \"{a}\"")),
            (format!("stream {{ server {{ listen 127.0.0.1:9000; pass {a}; }} }}"), format!("\"{a}\" of the \"pass\" directive")),
            (format!("http {{ server {{ listen {a}; }} }}"), format!("\"{a}\" of the \"listen\" directive")),
            (format!("http {{ access_log syslog:server={a}; }}"), format!("syslog server \"{a}\"")),
            (format!("mail {{ auth_http http://{a}/x; }}"), format!("auth_http \"{a}/x\"")),
        ] {
            assert_eq!(build_text(&conf).unwrap_err(), format!("invalid port in {what} in t.conf:1"));
        }
    }
}
