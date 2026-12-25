use super::*;

#[test]
fn chunked_transfer_encoding() {
    let c = build_text("http { server { location /a { chunked_transfer_encoding off; } location /b { } } }").unwrap();
    let l = &c.servers[0].locations;
    assert_eq!((l[0].level.chunked, l[1].level.chunked), (false, true));
    assert!(build_text("http { chunked_transfer_encoding x; }").is_err());
}

#[test]
fn body_files_and_no_limit() {
    let c = build_text("http { server { client_max_body_size 0; client_body_in_file_only clean; client_body_temp_path /t 1 2; } }").unwrap();
    let l = &c.servers[0].level;
    assert_eq!((l.max_body, l.body_in_file_only, l.body_clean, l.body_temp_levels.as_slice()), (u64::MAX, true, true, &[1, 2][..]));
    assert_eq!(build_text("http { client_body_in_file_only yes; }").unwrap_err(), "invalid value \"yes\" in t.conf:1");
    assert_eq!(build_text("http { client_body_temp_path /t 0; }").unwrap_err(), "\"client_body_temp_path\" directive invalid value in t.conf:1");
    assert_eq!(build_text("http { client_body_temp_path /t 5 6; }").unwrap_err(), "\"client_body_temp_path\" directive invalid value in t.conf:1");
}

#[test]
fn headers_inherited() {
    let c = build_text(
        "http { add_header A a; add_trailer T t; server { \
         location /m { add_header_inherit merge; add_header B b; add_trailer U u; } \
         location /o { add_header_inherit off; add_trailer_inherit merge; } location /n { add_header B b; } } \
         server { add_header_inherit merge; add_trailer_inherit merge; add_header B b; add_trailer U u; \
         location / { add_header C c; add_header D d; add_trailer V v; add_trailer W w; } } }",
    )
    .unwrap();
    let names = |l: &Level| (l.add_header.iter().map(|h| h.0.as_str()).collect::<Vec<_>>().join(""), l.add_trailer.iter().map(|h| h.0.as_str()).collect::<Vec<_>>().join(""));
    let [m, o, n] = [0, 1, 2].map(|i| names(&c.servers[0].locations[i].level));
    assert_eq!((m.0.as_str(), m.1.as_str(), o.0.as_str(), o.1.as_str(), n.0.as_str(), n.1.as_str()), ("BA", "U", "", "T", "B", "T"));
    assert_eq!(names(&c.servers[1].locations[0].level), ("CDBA".to_string(), "VWUT".to_string()));
    assert_eq!(c.servers[0].locations[0].level.add_inherit, [Inherit::Merge, Inherit::On]);
    assert_eq!(build_text("http { add_header_inherit yes; }").unwrap_err(), "invalid value \"yes\" in t.conf:1");
}

#[test]
fn max_headers() {
    let c = build_text("http { max_headers 5; server { } server { max_headers 7; } }").unwrap();
    assert_eq!((c.servers[0].level.max_headers, c.servers[1].level.max_headers), (5, 7));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.max_headers, 1000);
    assert_eq!(build_text("http { max_headers x; }").unwrap_err(), "\"max_headers\" directive invalid number in t.conf:1");
}

#[test]
fn early_hints() {
    let c = build_text("http { early_hints $uri 1; server { location / { } location /off { early_hints 0; } } }").unwrap();
    let [on, off] = [0, 1].map(|i| c.servers[0].locations[i].level.early_hints.len());
    assert_eq!((on, off), (2, 1));
    assert!(build_text("http { server { early_hints; } }").is_err());
}

#[test]
fn keepalive_settings() {
    let c = build_text("http { server { keepalive_requests 2; keepalive_timeout 1 9; location /a { keepalive_timeout 30s; keepalive_time 1s; keepalive_disable none; } location /b { keepalive_disable safari msie6; } } }").unwrap();
    let s = &c.servers[0];
    let (a, b) = (&s.locations[0].level, &s.locations[1].level);
    assert_eq!((s.level.keepalive_requests, s.level.keepalive_timeout, s.level.keepalive_header), (2, Duration::from_secs(1), Some(9)));
    assert_eq!((a.keepalive_requests, a.keepalive_timeout, a.keepalive_header, a.keepalive_time), (2, Duration::from_secs(30), Some(9), Duration::from_secs(1)));
    assert_eq!((a.keepalive_disable_msie6, a.keepalive_disable_safari, b.keepalive_disable_msie6, b.keepalive_disable_safari), (false, false, true, true));
    assert_eq!((s.level.keepalive_time, s.level.keepalive_disable_msie6), (Duration::from_secs(3600), true));
    assert_eq!(build_text("http { keepalive_requests x; }").unwrap_err(), "\"keepalive_requests\" directive invalid number in t.conf:1");
    assert_eq!(build_text("http { keepalive_timeout 1x; }").unwrap_err(), "\"keepalive_timeout\" directive invalid value in t.conf:1");
    let ms = |value: &str| build_text(&format!("http {{ keepalive_timeout {value}; server {{ }} }}")).map(|c| (c.servers[0].level.keepalive_timeout, c.servers[0].level.keepalive_header));
    assert_eq!(ms("500ms"), Ok((Duration::from_millis(500), None)));
    assert_eq!(ms("500ms 10"), Ok((Duration::from_millis(500), Some(10))));
    assert_eq!(build_text("http { keepalive_timeout 1 500ms; }").unwrap_err(), "\"keepalive_timeout\" directive invalid value in t.conf:1");
    assert_eq!(build_text("http { keepalive_disable opera; }").unwrap_err(), "invalid value \"opera\" in t.conf:1");
}

#[test]
fn header_buffers() {
    let c = build_text("http { connection_pool_size 128; client_header_buffer_size 128; server { large_client_header_buffers 5 256; } }").unwrap();
    assert_eq!((c.servers[0].level.header_buffer, c.servers[0].level.large_header_buffers), (128, (5, 256)));
    let e = build_text("http { large_client_header_buffers 0 1k; }").unwrap_err();
    assert_eq!(e, "\"large_client_header_buffers\" directive invalid value in t.conf:1");
    assert!(build_text("http { connection_pool_size 1x; }").is_err());
    let e = build_text("http { connection_pool_size 16k; server { large_client_header_buffers 4 16k; } server { } }").unwrap_err();
    assert_eq!(e, "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t.conf:1");
    let text = "http {\nserver {\nconnection_pool_size 16k;\nlarge_client_header_buffers 4 8k;\n}\n}";
    assert_eq!(build_text(text).unwrap_err(), "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t.conf:6");
    assert_eq!(analyzed(text).0.unwrap_err(), "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t.conf:6");
    assert!(build_text("http { connection_pool_size 16k; large_client_header_buffers 4 16k; server { } }").is_ok());
    let e = build_text("http { server { proxy_cache z; } server { connection_pool_size 16k; } }").unwrap_err();
    assert_eq!(e, "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t.conf:1");
}

#[test]
fn reset_timedout_connection() {
    let c = build_text("http { reset_timedout_connection on; server { location /a { reset_timedout_connection off; } location /b { } } server { } }").unwrap();
    let (s, l) = (&c.servers[0], &c.servers[0].locations);
    assert_eq!((s.level.reset_timedout_connection, l[0].level.reset_timedout_connection, l[1].level.reset_timedout_connection, c.servers[1].level.reset_timedout_connection), (true, false, true, true));
    assert!(!build_text("http { server { } }").unwrap().servers[0].level.reset_timedout_connection);
}

#[test]
fn lingering_close() {
    let c = build_text("http { lingering_close always; server { location /a { lingering_close on; } location /b { } } server { lingering_close off; } }").unwrap();
    let l = &c.servers[0].locations;
    assert_eq!((l[0].level.lingering_close, l[1].level.lingering_close, c.servers[1].level.lingering_close), (Some(false), Some(true), None));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.lingering_close, Some(false));
    assert_eq!(build_text("http { lingering_close yes; }").unwrap_err(), "invalid value \"yes\" in t.conf:1");
}

#[test]
fn sendfile() {
    let of = |text: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {text} }} }}")).map(|c| { let l = c.servers[0].level.clone(); (l.sendfile, l.sendfile_max_chunk, l.tcp_nopush, l.tcp_nodelay) });
    assert_eq!(of(""), Ok((false, 2 << 20, false, true)));
    assert_eq!(of("sendfile on; sendfile_max_chunk 0; tcp_nopush ON; tcp_nodelay off;"), Ok((true, 0, true, false)));
    for (text, error) in [
        ("sendfile_max_chunk x;", "\"sendfile_max_chunk\" directive invalid value"),
        ("sendfile_max_chunk 1g;", "\"sendfile_max_chunk\" directive invalid value"),
        ("tcp_nopush 1;", "invalid value \"1\" in \"tcp_nopush\" directive, it must be \"on\" or \"off\""),
        ("tcp_nodelay on; tcp_nodelay on;", "\"tcp_nodelay\" directive is duplicate"),
        ("sendfile_max_chunk 1; sendfile_max_chunk 1;", "\"sendfile_max_chunk\" directive is duplicate"),
        ("location / { if ($args) { sendfile_max_chunk 1; } }", "\"sendfile_max_chunk\" directive is not allowed here"),
        ("location / { if ($args) { tcp_nopush on; } }", "\"tcp_nopush\" directive is not allowed here"),
    ] {
        assert!(of(text).unwrap_err().starts_with(error), "{text} {:?}", of(text));
    }
    assert!(of("location / { if ($args) { sendfile on; } }").is_ok());
    assert!(of("postpone_output 0; location / { postpone_output 2k; }").is_ok());
    let postpone = |text: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {text} }} }}")).unwrap().servers[0].level.postpone_output;
    assert_eq!((postpone(""), postpone("postpone_output 0;"), postpone("postpone_output 2k;")), (1460, 0, 2048));
    for (text, error) in [
        ("postpone_output x;", "\"postpone_output\" directive invalid value"),
        ("postpone_output 1; postpone_output 1;", "\"postpone_output\" directive is duplicate"),
        ("location / { if ($args) { postpone_output 1; } }", "\"postpone_output\" directive is not allowed here"),
    ] {
        assert!(of(text).unwrap_err().starts_with(error), "{text} {:?}", of(text));
    }
}

#[test]
fn send_timeout() {
    let c = build_text("http { send_timeout 2s; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; send_timeout 0; } }").unwrap();
    assert_eq!((c.servers[0].level.send_timeout, c.servers[1].level.send_timeout), (Duration::from_secs(2), Duration::ZERO));
    assert_eq!(build_text("http { }").unwrap().servers.first().map(|s| s.level.send_timeout), None);
}

#[test]
fn http2_and_client_timeouts() {
    let c = build_text("http { http2_chunk_size 1; client_body_timeout 2s; server { http2_max_concurrent_streams 1; client_header_timeout 3s; location / { output_buffers 2 1m; http2_chunk_size 64k; } } }").unwrap();
    let (s, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((s.http2_chunk_size, s.http2_max_concurrent_streams, s.client_header_timeout, l.client_body_timeout, l.http2_chunk_size), (1, 1, Duration::from_secs(3), Duration::from_secs(2), 64 << 10));
    assert!(build_text("http { http2_chunk_size 0; }").is_err());
    let c = build_text("http { http2_body_preread_size 2147483647; server { http2_body_preread_size 0; } server { } }").unwrap();
    assert_eq!((c.servers[0].level.http2_body_preread_size, c.servers[1].level.http2_body_preread_size), (0, (1 << 31) - 1));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.http2_body_preread_size, 1 << 16);
    assert!(build_text("http { http2_body_preread_size 2147483648; }").is_err());
    assert!(build_text("http { output_buffers 0 1m; }").is_err());
    assert!(build_text("http { client_body_in_file_only CLEAN; client_body_in_single_buffer ON; }").is_ok());
    assert!(build_text("http { http2_max_concurrent_streams x; }").is_err());
}

#[test]
fn client_header_timeout_millis() {
    assert_eq!(build_text("http { server { client_header_timeout 200ms; } }").unwrap().servers[0].level.client_header_timeout, Duration::from_millis(200));
}

#[test]
fn client_body_timeout_millis() {
    assert_eq!(build_text("http { server { client_body_timeout 200ms; } }").unwrap().servers[0].level.client_body_timeout, Duration::from_millis(200));
}

#[test]
fn send_timeout_millis() {
    assert_eq!(build_text("http { server { send_timeout 200ms; } }").unwrap().servers[0].level.send_timeout, Duration::from_millis(200));
}

#[test]
fn keepalive_time_millis() {
    assert_eq!(build_text("http { server { keepalive_time 200ms; } }").unwrap().servers[0].level.keepalive_time, Duration::from_millis(200));
    assert_eq!(build_text("http { keepalive_time 1x; }").unwrap_err(), "\"keepalive_time\" directive invalid value in t.conf:1");
}

#[test]
fn resolver_timeout_millis() {
    assert_eq!(build_text("http { server { resolver_timeout 200ms; } }").unwrap().servers[0].level.resolver_timeout, Duration::from_millis(200));
}

#[test]
fn geo_declared_again_on_reload() {
    let conf = |v: &str| format!("http {{ geo $geo_reload {{ default {v}; 10.0.0.0/8 net; }} server {{ location / {{ return 200 $geo_reload; }} }} }}");
    let built = |v: &str| crate::geo::find_in(&build_text(&conf(v)).unwrap().servers[0].tables.names.geos, "geo_reload").unwrap();
    assert_eq!(built("first").lookup(crate::geo::addr("192.0.2.1")), "first");
    let geo = built("second");
    assert_eq!(geo.lookup(crate::geo::addr("192.0.2.1")), "second");
    assert_eq!(geo.lookup(crate::geo::addr("10.1.2.3")), "net");
}

#[test]
fn variables_read_the_same_on_every_build_and_thread() {
    let good = "http { geo $names_geo { default g; } map $names_geo $names_map { default m$names_split; } split_clients $names_geo $names_split { 50% a; * b; } server { location / { return 200 $names_map$names_geo$names_split; } } }";
    let bad = "http { map $uri $names_bad { default $names_unknown; } }";
    let run = move || {
        let ok = build_text(good);
        let known = ok.as_ref().map(|c| ["names_geo", "names_map", "names_split", "names_unknown"].map(|n| crate::vars::builtin_in(&c.servers[0].tables.names, n))).unwrap_or_default();
        let err = build_text(bad).map(|_| ());
        (ok.map(|_| ()), err, known)
    };
    let first = run();
    assert_eq!(first.0, Ok(()));
    assert!(first.1.as_ref().is_err_and(|e| e.contains("unknown \"names_unknown\" variable")));
    assert_eq!(first.2, [true, true, true, false]);
    assert_eq!(run(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(run)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
}

#[test]
fn file_variables_are_flagged_per_config() {
    let a = build_text("http { server { listen 127.0.0.1:8080; location / { return 200 $request_filename; } } }").unwrap();
    let b = build_text("http { server { listen 127.0.0.1:8080; location / { return 200 $uri; } } }").unwrap();
    assert!(a.servers[0].tables.names.files_used());
    assert!(!b.servers[0].tables.names.files_used());
}

#[test]
fn ssi_on_flags_file_variables() {
    let on = build_text("http { server { listen 127.0.0.1:8080; location / { ssi on; } } }").unwrap();
    let off = build_text("http { ssi off; server { listen 127.0.0.1:8080; location / { ssi off; } } }").unwrap();
    assert!(on.servers[0].tables.names.files_used());
    assert!(!off.servers[0].tables.names.files_used());
}

#[test]
fn resolver_is_built_from_its_plain_value() {
    let args = ["127.0.0.1", "valid=30s", "ipv6=off"].map(String::from);
    let c = build_text("http { resolver 127.0.0.1 valid=30s ipv6=off; server { listen 127.0.0.1:8080; } }").unwrap();
    let built = c.servers[0].level.resolver.as_ref().unwrap();
    let expected = crate::resolver::Resolver::new(crate::resolver::Params::parse(&args, "t.conf:1", &crate::host::Os, false, &mut crate::config::Notes::default()).unwrap());
    expected.logs.set(built.logs.get().unwrap().clone()).unwrap();
    assert_eq!(format!("{built:?}"), format!("{expected:?}"));
    assert!(build_text("http { resolver 127.0.0.1 ipv4=maybe; }").unwrap_err().contains("invalid parameter: ipv4=maybe in t.conf:1"));
}

#[test]
fn inheriting_levels_share_one_resolver() {
    let c = build_text("http { resolver 127.0.0.1; server { listen 127.0.0.1:8080; location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } location /c { resolver 127.0.0.1; } } server { listen 127.0.0.1:8081; resolver 127.0.0.2; location /d { } } server { listen 127.0.0.1:8082; } }").unwrap();
    let resolver = |l: &Level| l.resolver.clone().unwrap();
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let http = resolver(&s.level);
    let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&s.locations[0].level, &s.locations[1].level, &**inner, &**limited, &c.servers[2].level] { assert!(Arc::ptr_eq(&http, &resolver(l))) }
    assert!(!Arc::ptr_eq(&http, &resolver(&s.locations[2].level)));
    assert!(!Arc::ptr_eq(&http, &resolver(&t.level)));
    assert!(Arc::ptr_eq(&resolver(&t.level), &resolver(&t.locations[0].level)));
}

#[test]
fn resolvers_are_read_as_parameters_and_built_once_per_directive() {
    let text = "events { } http { resolver 127.0.0.1:5353 valid=5s ipv6=off; upstream u { zone d6c_u 1m; server example.net:80 resolve; } upstream own { zone d6c_own 1m; resolver 127.0.0.1:5353 valid=5s ipv6=off; server example.net:80 resolve; } server { listen 127.0.0.1:8080; location /v { proxy_pass http://$host; } } } stream { resolver 127.0.0.1:5354; upstream s { zone d6c_s 1m; server example.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass s; } server { listen 127.0.0.1:9001; proxy_pass s; resolver 127.0.0.1:5354; } server { listen 127.0.0.1:9002; proxy_pass s; resolver off; } } mail { auth_http 127.0.0.1:80; resolver 127.0.0.1:5355; server { listen 127.0.0.1:8025; protocol smtp; } server { listen 127.0.0.1:8026; protocol smtp; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    let params = |args: &[&str]| crate::resolver::Params::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), "", &crate::host::Os, false, &mut crate::config::Notes::default()).unwrap();
    let level = read.config.servers[0].level.resolver_id.unwrap();
    let group = |name: &str| read.upstreams[name].resolver.unwrap().0;
    assert_eq!(group("u"), level);
    assert_ne!(group("own"), level);
    for id in [level, group("own")] { assert_eq!(read.resolvers[&id], params(&["127.0.0.1:5353", "valid=5s", "ipv6=off"])) }
    let stream: Vec<_> = read.stream.iter().map(|s| s.level.resolver).collect();
    assert_eq!((stream[0], stream[2]), (read.stream_groups[0].resolver.map(|r| r.0), None));
    assert_ne!(stream[0], stream[1]);
    for id in &stream[..2] { assert_eq!(read.resolvers[&id.unwrap()], params(&["127.0.0.1:5354"])) }
    assert_eq!(read.mail[0].server.resolver, read.mail[1].server.resolver);
    assert_eq!(read.resolvers[&read.mail[0].server.resolver.unwrap()], params(&["127.0.0.1:5355"]));
    assert_eq!(read.resolvers.len(), 5);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let http = c.servers[0].level.resolver.as_ref().unwrap();
    let group = |name: &str| &c.upstreams.iter().find(|u| u.name == name).unwrap().resolver.as_ref().unwrap().0;
    assert!(Arc::ptr_eq(http, group("u")) && Arc::ptr_eq(http, c.servers[0].locations[0].level.resolver.as_ref().unwrap()));
    assert!(!Arc::ptr_eq(http, group("own")));
    let (server, own) = (c.stream[0].resolver.as_ref().unwrap(), c.stream[1].resolver.as_ref().unwrap());
    assert!(Arc::ptr_eq(server, &c.stream[0].group.as_ref().unwrap().resolver.as_ref().unwrap().0));
    assert!(!Arc::ptr_eq(server, own) && c.stream[2].resolver.is_none());
    assert!(Arc::ptr_eq(&c.mail[0].resolver.as_ref().unwrap().0, &c.mail[1].resolver.as_ref().unwrap().0));
}

#[test]
fn quic_host_key_reads_its_path_and_checked_bytes() {
    let dir = std::env::temp_dir().join(format!("twinx-quic-read-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("host.key"), "k".repeat(32)).unwrap();
    let main = parse("events { } http { server { quic_host_key host.key; } }", Path::new("t.conf")).unwrap();
    let keys = |kept: Option<&mut Vec<crate::config::Note>>| match super::super::read(&main, &dir, &crate::host::Os, kept) {
        Ok(r) => r.quic_keys.into_values().collect::<Vec<_>>(),
        Err(r) => panic!("{}", r.error),
    };
    assert_eq!(keys(None), vec![(dir.join("host.key"), Some("k".repeat(32).into_bytes().into_boxed_slice()))]);
    assert_eq!(keys(Some(&mut Vec::new())), vec![(dir.join("host.key"), None)]);
    let key = crate::conf::quic_build::host_key(None);
    crate::conf::quic_build::run(crate::conf::quic::Load { path: dir.join("host.key"), at: "t.conf:1".into(), id: 7 }, &crate::disk::Disk, &HashMap::from([(7, key.clone())])).unwrap();
    assert_eq!(key.get().map(|k| &k[..]), Some("k".repeat(32).as_bytes()));
    assert!(crate::conf::quic_build::host_key(None).get().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quic_host_key_is_built_from_its_plain_value() {
    let dir = std::env::temp_dir().join(format!("twinx-quic-plain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("host.key"), "k".repeat(32)).unwrap();
    let built = |text: &str| build(&crate::config::parse(&format!("events {{ }} http {{ {text} }}"), Path::new("t.conf"), &crate::disk::Disk).unwrap(), &dir);
    let c = built("quic_host_key host.key; server { listen 127.0.0.1:8080; location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } } server { listen 127.0.0.1:8081; quic_host_key host.key; location /c { } } server { listen 127.0.0.1:8082; }").unwrap();
    let key = |s: usize| c.servers[s].level.quic_host_key.clone().unwrap();
    let held = |l: &Level| l.quic_host_key.clone().unwrap();
    assert_eq!(key(0).get().map(|k| &k[..]), Some("k".repeat(32).as_bytes()));
    assert_eq!(format!("{:?}", key(0)), format!("{:?}", key(1)));
    assert!(!Arc::ptr_eq(&key(0), &key(1)));
    assert!(Arc::ptr_eq(&key(0), &key(2)));
    let s = &c.servers[0];
    let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&s.locations[0].level, &s.locations[1].level, &**inner, &**limited] { assert!(Arc::ptr_eq(&key(0), &held(l))) }
    assert!(Arc::ptr_eq(&key(1), &held(&c.servers[1].locations[0].level)));
    assert!(built("server { listen 127.0.0.1:8080; }").unwrap().servers[0].level.quic_host_key.is_none());
    assert_eq!(built("server { quic_host_key none.key; }").unwrap_err(), format!("open() \"{}\" failed (2: No such file or directory) in t.conf:1", dir.join("none.key").display()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bitmask_values_given_twice_warn_as_nginx_does() {
    let dup = |v: &str| format!("duplicate value \"{v}\" in t.conf:1");
    let c = build_text("http { gzip_proxied expired expired; keepalive_disable msie6; keepalive_disable safari msie6; server { location / { proxy_next_upstream error timeout error; fastcgi_next_upstream http_500; fastcgi_next_upstream http_500; proxy_ignore_headers Expires; proxy_ignore_headers expires; dav_methods put PUT; userid_flags samesite=strict samesite=lax; memcached_next_upstream not_found off not_found; } } }").unwrap();
    assert_eq!(c.warnings, [dup("expired"), dup("msie6"), dup("error"), dup("http_500"), dup("expires"), dup("PUT"), dup("samesite=lax"), dup("not_found")]);
    for m in ["proxy", "fastcgi", "scgi", "uwsgi"] {
        let c = build_text(&format!("http {{ {m}_cache_methods GET HEAD; {m}_cache_methods head; server {{ {m}_cache_use_stale error; {m}_cache_use_stale updating error; {m}_ignore_headers Vary Vary; }} }}")).unwrap();
        assert_eq!(c.warnings, [dup("head"), dup("error"), dup("Vary")], "{m}");
        let c = build_text(&format!("http {{ {m}_next_upstream error; server {{ {m}_next_upstream error; location / {{ {m}_next_upstream timeout; }} }} }}")).unwrap();
        assert!(c.warnings.is_empty(), "{m}");
    }
    let c = build_text("http { grpc_next_upstream off off; grpc_ignore_headers Set-Cookie set-cookie; }").unwrap();
    assert_eq!(c.warnings, [dup("off"), dup("set-cookie")]);
    let c = build_text("http { server { location / { proxy_next_upstream error; location /a { proxy_next_upstream error error; } } } }").unwrap();
    assert_eq!(c.warnings, [dup("error")]);
    assert_eq!(refuse_text("http { dav_methods put put bad; }"), Refused { error: "invalid value \"bad\" in t.conf:1".to_string(), warnings: vec![dup("put")] });
}

#[test]
fn bitmask_values_are_read_without_case_as_nginx_does() {
    let read = |lines: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ {lines} }} }} }}")).map(|c| c.servers[0].locations[0].level.clone()).unwrap();
    let lines = "proxy_next_upstream Error HTTP_502 Non_Idempotent; fastcgi_next_upstream TIMEOUT Updating; grpc_next_upstream Http_429 Invalid_Header; memcached_next_upstream Not_Found Invalid_Response; scgi_next_upstream Updating HTTP_404; uwsgi_next_upstream UPDATING; proxy_cache_use_stale Updating HTTP_504; fastcgi_cache_use_stale Error; scgi_cache_use_stale Timeout; uwsgi_cache_use_stale Invalid_Header; gzip_proxied Expired No-Cache AUTH; keepalive_disable MSIE6 Safari; userid_flags Secure HttpOnly SameSite=Lax;";
    let (upper, lower) = (read(lines), read(&lines.to_ascii_lowercase()));
    assert_eq!(upper.proxy_next_upstream, ["error", "http_502", "non_idempotent"]);
    assert_eq!(upper.scgi_next_upstream.0, ["updating", "http_404"]);
    assert_eq!(upper.uwsgi_next_upstream.0, ["updating"]);
    assert_eq!((&upper.proxy_next_upstream, &upper.fastcgi_next_upstream, &upper.grpc_next_upstream, &upper.memcached_next_upstream, &upper.scgi_next_upstream, &upper.uwsgi_next_upstream), (&lower.proxy_next_upstream, &lower.fastcgi_next_upstream, &lower.grpc_next_upstream, &lower.memcached_next_upstream, &lower.scgi_next_upstream, &lower.uwsgi_next_upstream));
    assert_eq!((&upper.proxy_cache_use_stale, &upper.fastcgi_cache_use_stale, &upper.scgi_cache_use_stale, &upper.uwsgi_cache_use_stale), (&lower.proxy_cache_use_stale, &lower.fastcgi_cache_use_stale, &lower.scgi_cache_use_stale, &lower.uwsgi_cache_use_stale));
    assert_eq!((upper.gzip_proxied, upper.keepalive_disable_msie6, upper.keepalive_disable_safari, &upper.userid), (lower.gzip_proxied, true, true, &lower.userid));
    assert_eq!(upper.gzip_proxied, read("gzip_proxied expired no-cache auth;").gzip_proxied);
    assert!(upper.userid.secure && upper.userid.httponly && upper.userid.samesite == Some("lax"));
    let off = read("proxy_next_upstream OFF; scgi_next_upstream Off; proxy_cache_use_stale oFF;");
    assert!(off.proxy_next_upstream.is_empty() && off.scgi_next_upstream.0.is_empty() && off.proxy_cache_use_stale.is_empty());
    for line in ["keepalive_disable MSIE7;", "proxy_next_upstream Updated;", "gzip_proxied No_Cache;", "userid_flags SameSite;", "grpc_next_upstream Updating;", "memcached_next_upstream HTTP_404;"] {
        let bad = line.split_whitespace().nth(1).unwrap().trim_end_matches(';');
        assert_eq!(build_text(&format!("http {{\n{line}\n}}")).unwrap_err(), format!("invalid value \"{bad}\" in t.conf:2"), "{line}");
    }
}

#[test]
fn flag_and_enum_values_are_read_without_case_as_nginx_does() {
    let read = |lines: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ {lines} }} }} }}")).map(|c| c.servers[0].locations[0].level.clone()).unwrap();
    let lines = "sendfile ON; gzip On; gzip_static Always; proxy_buffering OFF; server_tokens OFF; lingering_close ALWAYS; if_modified_since Before; add_header_inherit Merge; add_trailer_inherit OFF; satisfy Any; limit_req_log_level Notice; limit_conn_log_level WARN; autoindex_format JSONP; userid V1; client_body_in_file_only Clean; proxy_http_version 1.0;";
    let (upper, lower) = (read(lines), read(&lines.to_ascii_lowercase()));
    let fields = |l: &Level| (l.sendfile, l.gzip, l.gzip_static, l.proxy_buffering, l.server_tokens, l.lingering_close, l.if_modified_since, l.satisfy_any, l.limit_req_log_level, l.limit_conn_log_level, l.body_in_file_only, l.body_clean);
    assert_eq!(fields(&upper), (true, true, Some(true), false, false, Some(true), Some(true), true, 2, 3, true, true));
    assert_eq!((upper.proxy_http_11, lower.proxy_http_11), (false, false));
    assert_eq!(fields(&upper), fields(&lower));
    assert_eq!((&upper.add_inherit, &upper.autoindex_format, &upper.userid), (&lower.add_inherit, &lower.autoindex_format, &lower.userid));
    assert_ne!(upper.add_inherit, read("").add_inherit);
    assert_ne!(upper.autoindex_format, read("").autoindex_format);
    assert_eq!(build_text("http { sendfile Yes; }").unwrap_err(), "invalid value \"Yes\" in \"sendfile\" directive, it must be \"on\" or \"off\" in t.conf:1");
    assert_eq!(build_text("http { satisfy Some; }").unwrap_err(), "invalid value \"Some\" in t.conf:1");
    assert_eq!(build_text("http { server_tokens Built; }").unwrap_err(), "invalid value \"Built\" in t.conf:1");
}
