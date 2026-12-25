use super::*;

#[test]
fn proxy_cache_zones() {
    let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; proxy_cache_valid 1m; proxy_cache_valid 404 any 2m; server { listen 127.0.0.1:8080; location / { proxy_cache Z; } location /off { proxy_cache off; proxy_cache_valid 200 0; } } }").unwrap();
    let (outer, locations) = (&c.servers[0].level, &c.servers[0].locations);
    assert!(outer.proxy_cache.is_none());
    assert_eq!(outer.proxy_cache_valid.len(), 5);
    let at = |path: &str| &locations.iter().find(|l| l.path == path).unwrap().level;
    assert!(at("/").proxy_cache.is_some());
    assert!(at("/off").proxy_cache.is_none() && at("/off").proxy_cache_valid.len() == 1);
    let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; server { proxy_cache $arg_c; } }").unwrap();
    assert!(matches!(&c.servers[0].level.proxy_cache, Some(CacheZone::Named(_, "proxy", zones)) if zones.contains_key("Z")));
    assert!(build_text("http { server { proxy_cache $nothing_known; } }").is_err());
    let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; proxy_cache_lock on; server { listen 127.0.0.1:8080; location / { } location /off { proxy_cache_lock off; } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_lock).collect::<Vec<_>>(), [true, false]);
    assert!(build_text("http { proxy_cache_lock yes; }").is_err());
    let c = build_text("http { proxy_cache_methods get; server { listen 127.0.0.1:8080; location / { } location /post { proxy_cache_methods POST; } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_post).collect::<Vec<_>>(), [false, true]);
    assert_eq!(build_text("http { proxy_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
    let refused = |paths: &str| build_text(&format!("http {{ {paths} }}")).unwrap_err();
    assert_eq!(refused("proxy_cache_path c levels=3 keys_zone=A:1m;"), "invalid \"levels\" \"levels=3\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c levels=1:1:1:1 keys_zone=A:1m;"), "invalid \"levels\" \"levels=1:1:1:1\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A;"), "invalid keys zone size \"keys_zone=A\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:x;"), "invalid keys zone size \"keys_zone=A:x\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1k;"), "keys zone \"keys_zone=A:1k\" is too small in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m inactive=x;"), "invalid inactive value \"inactive=x\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m manager_files=x;"), "invalid manager_files value \"manager_files=x\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m loader_files=+5;"), "invalid loader_files value \"loader_files=+5\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m loader_sleep=1y;"), "invalid loader_sleep value \"loader_sleep=1y\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m manager_threshold=5ms10s;"), "invalid manager_threshold value \"manager_threshold=5ms10s\" in t.conf:1");
    assert!(build_text("http { proxy_cache_path c keys_zone=A:1m loader_files=5000000000 loader_threshold=10s5ms manager_sleep=1h; }").is_ok());
    assert_eq!(millis("10s5ms"), Ok(Duration::from_millis(10_005)));
    assert_eq!(millis("50"), Ok(Duration::from_secs(50)));
    assert_eq!(millis("1w1d1h1m1s1ms"), Ok(Duration::from_millis(694_861_001)));
    assert!(millis("1M").is_err() && millis("ms").is_err() && millis("1s1s").is_err() && millis("").is_err());
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m nosuch;"), "invalid parameter \"nosuch\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m nosuch=1;"), "invalid parameter \"nosuch=1\" in t.conf:1");
    assert_eq!(refused("proxy_cache_path c keys_zone=A:1m; proxy_cache_path d keys_zone=A:1m;"), "duplicate zone \"A\" in t.conf:1");
    assert!(refused("proxy_cache_path c keys_zone=A:1m; proxy_cache_path c/ keys_zone=B:1m;").starts_with("the same path name"));
    assert!(build_text("http { proxy_cache_path c levels= keys_zone=A:1m use_temp_path=off inactive=1h max_size=1g min_free=1m loader_files=10 manager_sleep=50ms; proxy_cache_use_stale error non_idempotent; }").is_ok());
    let c = build_text("http { proxy_cache_lock_timeout 200ms; server { listen 127.0.0.1:8080; location / { } location /s { proxy_cache_lock_timeout 2s; } } server { listen 127.0.0.1:8081; } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_lock_timeout).collect::<Vec<_>>(), [Duration::from_millis(200), Duration::from_secs(2)]);
    assert_eq!(build_text("http { server { listen 127.0.0.1:8080; } }").unwrap().servers[0].level.proxy_cache_lock_timeout, crate::cache::LOCK_TIMEOUT);
    assert!(build_text("http { proxy_cache_lock_timeout x; }").is_err());
    let c = build_text("http { server { listen 127.0.0.1:8080; proxy_cache_lock_age 100ms; } server { listen 127.0.0.1:8081; } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_cache_lock_age, c.servers[1].level.proxy_cache_lock_age), (Duration::from_millis(100), crate::cache::LOCK_TIMEOUT));
    assert!(build_text("http { proxy_cache_lock_age x; }").is_err());
    let c = build_text("http { proxy_cache_bypass $arg_a; proxy_cache_bypass $arg_b $arg_c; proxy_no_cache $arg_d; proxy_cache_key $uri; proxy_cache_min_uses 2; proxy_cache_use_stale error http_404; server { location / { proxy_cache_use_stale off; } } }").unwrap();
    let l = &c.servers[0].level;
    assert_eq!((l.proxy_cache_bypass.len(), l.proxy_no_cache.len(), l.proxy_cache_key.is_some(), l.proxy_cache_min_uses), (3, 1, true, 2));
    assert_eq!(l.proxy_cache_use_stale, ["error", "http_404"]);
    assert!(c.servers[0].locations[0].level.proxy_cache_use_stale.is_empty());
    assert_eq!(build_text("http { proxy_cache_use_stale http_418; }").unwrap_err(), "invalid value \"http_418\" in t.conf:1");
    let c = build_text("http { proxy_cache_convert_head off; server { location / { proxy_cache_convert_head on; } } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_cache_convert_head, c.servers[0].locations[0].level.proxy_cache_convert_head), (false, true));
    assert!(build_text("http { server { } }").unwrap().servers[0].level.proxy_cache_convert_head);
    let c = build_text("http { proxy_force_ranges on; max_ranges 2; server { location / { max_ranges 0; } } }").unwrap();
    let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((server.proxy_force_ranges, server.max_ranges, location.proxy_force_ranges, location.max_ranges), (true, Some(2), true, Some(0)));
    assert!(build_text("http { max_ranges x; }").is_err());
    let c = build_text("http { proxy_cache_revalidate on; server { location / { proxy_cache_revalidate off; } } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_cache_revalidate, c.servers[0].locations[0].level.proxy_cache_revalidate), (true, false));
    assert!(!build_text("http { server { } }").unwrap().servers[0].level.proxy_cache_revalidate);
    let c = build_text("http { fastcgi_cache_bypass $arg_a; fastcgi_cache_bypass $arg_b $arg_c; fastcgi_no_cache $arg_d; fastcgi_cache_min_uses 2; fastcgi_cache_methods GET POST; fastcgi_cache_revalidate on; server { location / { fastcgi_cache_revalidate off; fastcgi_cache_methods get; } } }").unwrap();
    let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((l.fastcgi_cache_bypass.len(), l.fastcgi_no_cache.len(), l.fastcgi_cache_min_uses, l.fastcgi_cache_post, l.fastcgi_cache_revalidate), (3, 1, 2, true, true));
    assert_eq!((inner.fastcgi_cache_min_uses, inner.fastcgi_cache_post, inner.fastcgi_cache_revalidate), (2, false, false));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_cache_min_uses, 1);
    assert_eq!(build_text("http { fastcgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
    assert!(build_text("http { fastcgi_cache_min_uses x; }").is_err());
    let c = build_text("http { scgi_cache_bypass $arg_a; scgi_cache_bypass $arg_b $arg_c; scgi_no_cache $arg_d; scgi_cache_min_uses 2; scgi_cache_methods GET POST; scgi_cache_revalidate on; server { location / { scgi_cache_revalidate off; scgi_cache_methods get; } } }").unwrap();
    let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((l.scgi_cache_bypass.len(), l.scgi_no_cache.len(), l.scgi_cache_min_uses, l.scgi_cache_post, l.scgi_cache_revalidate), (3, 1, 2, true, true));
    assert_eq!((inner.scgi_cache_min_uses, inner.scgi_cache_post, inner.scgi_cache_revalidate, inner.fastcgi_cache_min_uses, inner.fastcgi_cache_post), (2, false, false, 1, false));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.scgi_cache_min_uses, 1);
    assert_eq!(build_text("http { scgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
    assert_eq!(build_text("http { scgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
    assert!(build_text("http { scgi_cache_use_stale off; }").is_ok());
    assert!(build_text("http { scgi_cache_lock_timeout x; }").is_err());
    assert_eq!(build_text("http { scgi_next_upstream http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
    assert!(build_text("http { scgi_next_upstream_tries x; }").is_err());
    assert_eq!(build_text("http { uwsgi_next_upstream http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
    assert!(build_text("http { uwsgi_next_upstream_tries x; }").is_err());
    assert!(build_text("http { uwsgi_read_timeout x; }").is_err());
    assert_eq!(build_text("http { scgi_ignore_headers X-Foo; }").unwrap_err(), "invalid value \"X-Foo\" in t.conf:1");
    assert_eq!(build_text("http { uwsgi_ignore_headers X-Foo; }").unwrap_err(), "invalid value \"X-Foo\" in t.conf:1");
    let c = build_text("http { fastcgi_cache_use_stale error http_500 updating; fastcgi_cache_background_update on; fastcgi_cache_lock on; fastcgi_cache_lock_timeout 300ms; fastcgi_cache_lock_age 2s; fastcgi_cache_max_range_offset 2; server { location / { fastcgi_cache_use_stale off; } } }").unwrap();
    let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!(l.fastcgi_cache_use_stale, ["error", "http_500", "updating"]);
    assert!(inner.fastcgi_cache_use_stale.is_empty());
    assert_eq!((l.fastcgi_cache_background_update, l.fastcgi_cache_lock, l.fastcgi_cache_lock_timeout, l.fastcgi_cache_lock_age, l.fastcgi_cache_max_range_offset), (true, true, Duration::from_millis(300), Duration::from_secs(2), Some(2)));
    let d = build_text("http { server { } }").unwrap();
    assert_eq!((d.servers[0].level.fastcgi_cache_lock_timeout, d.servers[0].level.fastcgi_cache_max_range_offset), (crate::cache::LOCK_TIMEOUT, None));
    assert_eq!(build_text("http { fastcgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
    let c = build_text("http { fastcgi_bind 127.0.0.2; fastcgi_next_upstream_tries 2; fastcgi_next_upstream_timeout 200ms; fastcgi_send_timeout 500ms; fastcgi_socket_keepalive on; server { location / { fastcgi_bind off; } location /v { fastcgi_bind $arg_a transparent; } } }").unwrap();
    let (l, off, var) = (&c.servers[0].level, &c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((l.fastcgi_bind.is_some(), off.fastcgi_bind.is_some(), var.fastcgi_bind.as_ref().map(|b| b.1)), (true, false, Some(true)));
    assert_eq!((l.fastcgi_next_upstream_tries, l.fastcgi_next_upstream_timeout, l.fastcgi_send_timeout, l.fastcgi_socket_keepalive), (2, Duration::from_millis(200), Duration::from_millis(500), true));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_send_timeout, Duration::from_secs(60));
    let c = build_text("http { fastcgi_connect_timeout 500ms; server { location / { } location /l { fastcgi_connect_timeout 2500ms; } } }").unwrap();
    assert_eq!((c.servers[0].locations[0].level.fastcgi_connect_timeout, c.servers[0].locations[1].level.fastcgi_connect_timeout), (Duration::from_millis(500), Duration::from_millis(2500)));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_connect_timeout, Duration::from_secs(60));
    assert!(build_text("http { fastcgi_connect_timeout x; }").is_err());
    assert_eq!(build_text("http { fastcgi_bind localhost; }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
    assert_eq!(build_text("events { } http { server { location / {\nfastcgi_send_lowat 1k; } } }").unwrap().warnings, ["\"fastcgi_send_lowat\" is not supported, ignored in t.conf:2"]);
    let text = "http { fastcgi_cache_path c1 keys_zone=fc:1m; uwsgi_cache_path c2 keys_zone=uc:1m; scgi_cache_path c3 keys_zone=sc:1m; scgi_cache sc;\n\
        server { listen 127.0.0.1:8080; fastcgi_cache fc; location / { uwsgi_cache uc; if ($arg_a) { return 404; } } location /k { fastcgi_cache_key $uri; scgi_cache off; } location /s { fastcgi_store on; limit_except GET { deny all; } } }\n\
        server { listen 127.0.0.1:8081; scgi_cache_key $uri; location / { limit_except GET { deny all; } } }\n}";
    let missing = |kind: &str, n: usize| std::iter::repeat_n(format!("no \"{kind}_cache_key\" for \"{kind}_cache\" in t.conf:4"), n);
    assert_eq!(build_text(text).unwrap().warnings, missing("fastcgi", 3).chain(missing("uwsgi", 2)).chain(missing("scgi", 5)).collect::<Vec<_>>());
    assert_eq!(build_text("http { fastcgi_cache_path c keys_zone=fc:1m; fastcgi_cache fc; fastcgi_cache_key $uri; server { location / { } } }").unwrap().warnings, Vec::<String>::new());
    let c = build_text("http { proxy_cache_background_update on; proxy_ignore_headers Expires Set-Cookie; proxy_ignore_headers X-Accel-Expires; server { location / { proxy_ignore_headers vary; } } }").unwrap();
    let (http, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((http.proxy_cache_background_update, http.proxy_ignore_headers.clone()), (true, vec!["expires".to_string(), "set-cookie".into(), "x-accel-expires".into()]));
    assert_eq!(l.proxy_ignore_headers, ["vary"]);
    assert!(build_text("http { proxy_ignore_headers Server; }").unwrap_err().starts_with("invalid value \"Server\" in "));
    assert!(build_text("http { proxy_cache_min_uses x; }").is_err());
    let c = build_text("http { proxy_cache_max_range_offset 1k; server { location / { } } server { location / { proxy_cache_max_range_offset 0; } } }").unwrap();
    let max = |i: usize| c.servers[i].locations[0].level.proxy_cache_max_range_offset;
    assert_eq!((max(0), max(1), Level::default().proxy_cache_max_range_offset), (Some(1024), Some(0), None));
    assert!(build_text("http { proxy_cache_max_range_offset x; }").is_err());
    assert_eq!(build_text("http { server { proxy_cache Z; } }").unwrap_err(), "\"proxy_cache\" zone \"Z\" is unknown in t.conf:1");
    for (text, message) in [
        ("http {\nserver {\nproxy_cache Z;\n}\n}", "\"proxy_cache\" zone \"Z\" is unknown"),
        ("http {\nserver {\nsecure_link_secret s;\nsecure_link $arg_h; }\n}", "\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\""),
        ("http {\nproxy_cache Z;\nserver {\nlocation / { proxy_cache off; } }\n}", "\"proxy_cache\" zone \"Z\" is unknown"),
    ] {
        assert_eq!(build_text(text).unwrap_err(), format!("{message} in t.conf:5"));
        assert_eq!(analyzed_text(text).0.unwrap_err(), format!("{message} in t.conf:5"));
    }
    for text in ["http {\nproxy_cache Z;\n}", "http {\nproxy_cache Z;\nserver { proxy_cache off; } }"] {
        assert_eq!(build_text(text).unwrap_err(), "zero size shared memory zone \"Z\"");
        assert_eq!(analyzed_text(text).0.unwrap_err(), "zero size shared memory zone \"Z\"");
    }
    assert_eq!(build_text("http { proxy_cache_path c levels=1; }").unwrap_err(), "\"proxy_cache_path\" must have \"keys_zone\" parameter in t.conf:1");
}

#[test]
fn http_end_zone_errors_order_against_later_errors() {
    for mix in ["proxy_cache Z;", "secure_link_secret s; secure_link $arg_h;"] {
        let inside = format!("http {{\nserver {{\nlocation / {{ {mix} }}\n}}\nclient_max_body_size abc;\n}}");
        assert_eq!(build_text(&inside).unwrap_err(), "\"client_max_body_size\" directive invalid value in t.conf:5");
        assert_eq!(analyzed_text(&inside).0.unwrap_err(), "\"client_max_body_size\" directive invalid value in t.conf:5");
    }
    for (mix, message) in [
        ("proxy_cache Z;", "\"proxy_cache\" zone \"Z\" is unknown"),
        ("secure_link_secret s; secure_link $arg_h;", "\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\""),
    ] {
        let after = format!("events {{ }}\nhttp {{\nserver {{\nlocation / {{ {mix} }}\n}}\n}}\nworker_processes abc;");
        assert_eq!(build_text(&after).unwrap_err(), format!("{message} in t.conf:6"));
        assert_eq!(analyzed_text(&after).0.unwrap_err(), format!("{message} in t.conf:6"));
    }
}

#[test]
fn cache_zones_keep_the_module_that_declares_them() {
    let used = "the shared memory zone \"Z\" is already declared for a different use";
    assert_eq!(build_text("http {\nfastcgi_cache_path c keys_zone=Z:1m;\nserver {\nproxy_cache Z;\n}\n}").unwrap_err(), format!("{used} in t.conf:4"));
    assert_eq!(build_text("http {\nproxy_cache_path c keys_zone=Z:1m;\nfastcgi_cache_path d keys_zone=Z:1m;\n}").unwrap_err(), format!("{used} in t.conf:3"));
    assert_eq!(build_text("http {\nproxy_cache Z;\nfastcgi_cache_path d keys_zone=Z:1m;\n}").unwrap_err(), format!("{used} in t.conf:3"));
    let same = build_text("http {\nproxy_cache_path c keys_zone=Z:1m;\nfastcgi_cache_path c keys_zone=Z:1m;\n}").unwrap_err();
    assert!(same.starts_with("the same path name") && same.ends_with("in t.conf:3"), "{same}");
    assert!(build_text("http {\nproxy_cache Z;\nproxy_cache_path c keys_zone=Z:1m;\nfastcgi_cache_path d keys_zone=F:1m;\nserver {\nfastcgi_cache F;\nproxy_cache Z;\n}\n}").is_ok());
    assert_eq!(build_text("http {\nserver {\nproxy_cache Z;\n}\nserver {\nscgi_cache Z;\n}\n}").unwrap_err(), format!("{used} in t.conf:6"));
    assert_eq!(build_text("http {\nfastcgi_cache Z;\nproxy_cache Z;\nproxy_cache_path c keys_zone=Z:1m;\n}").unwrap_err(), format!("{used} in t.conf:3"));
    assert!(build_text("http {\nproxy_cache_path c keys_zone=Z:1m;\nserver {\nuwsgi_cache $arg_z;\nfastcgi_cache off;\nproxy_cache Z;\n}\n}").is_ok());
}

#[test]
fn proxy_temp_files() {
    let c = build_text("http { server { location / { } } server { proxy_temp_path /t; proxy_max_temp_file_size 0; proxy_temp_file_write_size 8k; location / { } location /b { proxy_temp_path u 2 1; } } }").unwrap();
    let settings = |l: &Level| (l.proxy_temp_path.clone(), l.proxy_temp_levels.clone(), l.proxy_max_temp_file_size, l.proxy_temp_file_write_size);
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    assert_eq!(settings(&c.servers[0].locations[0].level), (dir.join("proxy_temp"), vec![1, 2], 1 << 30, None));
    assert_eq!(settings(&c.servers[1].locations[0].level), ("/t".into(), vec![], 0, Some(8192)));
    assert_eq!(settings(&c.servers[1].locations[1].level), (dir.join("u"), vec![2, 1], 0, Some(8192)));
    for v in ["0", "x", "5 6"] {
        assert_eq!(build_text(&format!("http {{ proxy_temp_path /t {v}; }}")).unwrap_err(), "\"proxy_temp_path\" directive invalid value in t.conf:1");
    }
}

#[test]
fn directories_of_temporary_files() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    for (http, want) in [
        ("", &[][..]),
        ("server { }", &["client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
        ("server { location / { client_body_temp_path a; } }", &["a", "client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
        ("server { client_body_temp_path a/; proxy_temp_path a; fastcgi_temp_path a; uwsgi_temp_path a; scgi_temp_path a; }", &["a"]),
        ("server { client_body_temp_path a; proxy_temp_path b 1; } server { proxy_temp_path /c/; }", &["a", "b", "/c/", "client_body_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
        ("client_body_temp_path a; proxy_temp_path b; fastcgi_temp_path e 1 2; server { client_body_temp_path c; location / { client_body_temp_path d; } } server { }", &["a", "b", "e", "c", "d", "uwsgi_temp", "scgi_temp"]),
    ] {
        let paths = build_text(&format!("http {{ {http} }}")).unwrap().temp_paths;
        let want: Vec<_> = want.iter().map(|p| dir.join(p).into_os_string()).collect();
        assert_eq!(paths.into_iter().map(PathBuf::into_os_string).collect::<Vec<_>>(), want, "{http}");
    }
}

#[test]
fn levels_of_temporary_files() {
    let prefix = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    let default = |name: &str, line: usize| format!("the path name \"{}\" in t.conf:{line} has the same name as default path, but the different levels, you need to define default path in http section", prefix.join(name).display());
    let same = |name: &str, first: usize, second: usize| format!("the same path name \"{}\" in t.conf:{first} has the different levels than in t.conf:{second}", prefix.join(name).display());
    for (http, want) in [
        ("client_body_temp_path /a;\nproxy_temp_path /a 1;", same("/a", 1, 2)),
        ("client_body_temp_path /a/ 1;\nproxy_temp_path /a/;", same("/a", 1, 2)),
        ("client_body_temp_path a/ 1;\nproxy_temp_path a 2;", same("a", 1, 2)),
        ("server { client_body_temp_path /a 1;\n}\nserver { location / { client_body_temp_path /a 1 1; } }", same("/a", 1, 3)),
        ("client_body_temp_path proxy_temp;\nserver { }", default("proxy_temp", 1)),
        ("\nproxy_temp_path client_body_temp 1; server { }", default("client_body_temp", 2)),
        ("server { proxy_buffers 1 4k; }\nserver { proxy_temp_path client_body_temp 1; }", default("client_body_temp", 2)),
        ("server { proxy_buffers 1 4k; }\nserver { client_body_temp_path proxy_temp; }", "there must be at least 2 \"proxy_buffers\" in t.conf:2".into()),
    ] {
        assert_eq!(build_text(&format!("http {{ {http} }}")).err(), Some(want), "{http}");
    }
    for http in ["client_body_temp_path /a 1 2; proxy_temp_path /a 1 2; server { }", "client_body_temp_path /a/ 1; proxy_temp_path /a 2;", "client_body_temp_path proxy_temp 1 2; server { }", "proxy_temp_path client_body_temp 1;"] {
        assert!(build_text(&format!("http {{ {http} }}")).is_ok(), "{http}");
    }
}

#[test]
fn a_store_turns_off_an_inherited_cache_and_a_cache_an_inherited_store() {
    for m in ["proxy", "fastcgi", "scgi", "uwsgi"] {
        let c = build_text(&format!("events {{ }} http {{ {m}_cache_path c keys_zone=Z:1m; {m}_cache_key k; \
            server {{ listen 127.0.0.1:8080; location /on {{ {m}_store on; location /on/in {{ }} location /on/back {{ {m}_cache Z; }} }} location /path {{ {m}_store /s$uri; }} location /off {{ {m}_store off; }} location /no {{ {m}_cache off; {m}_store on; }} {m}_cache Z; }} \
            server {{ listen 127.0.0.1:8081; {m}_store on; location /z {{ {m}_cache Z; location /z/in {{ {m}_cache off; }} }} location /named {{ {m}_cache $arg_z; }} location /off {{ {m}_cache off; }} }} }}")).unwrap();
        let on = |l: &Level| match m {
            "proxy" => (l.proxy_cache.is_some(), l.proxy_store.is_some()),
            "fastcgi" => (l.fastcgi_cache.is_some(), l.fastcgi_store.is_some()),
            "scgi" => (l.scgi_cache.is_some(), l.scgi_store.is_some()),
            _ => (l.uwsgi_cache.is_some(), l.uwsgi_store.is_some()),
        };
        let (cached, stored, neither) = ((true, false), (false, true), (false, false));
        let [s, t] = [0, 1].map(|i| &c.servers[i]);
        assert_eq!((on(&s.level), on(&t.level)), (cached, stored), "{m}");
        assert_eq!(s.locations.iter().map(|l| on(&l.level)).collect::<Vec<_>>(), [stored, stored, cached, stored, cached, stored], "{m}");
        assert_eq!(t.locations.iter().map(|l| on(&l.level)).collect::<Vec<_>>(), [cached, neither, cached, stored], "{m}");
    }
}

#[test]
fn proxy_store_takes_on_off_or_a_path() {
    let c = build_text("http { proxy_store on; proxy_store_access user:rw group:r; server { listen 127.0.0.1:8080; location /a { } location /b { proxy_store off; } location /c { proxy_store /s$uri; proxy_store_access all:r; } } }").unwrap();
    let [a, b, p] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
    assert!(matches!(a.proxy_store, Some(None)) && a.proxy_store_access == 0o640);
    assert!(b.proxy_store.is_none());
    assert!(matches!(p.proxy_store, Some(Some(_))) && p.proxy_store_access == 0o604);
    assert!(build_text("http { proxy_store_access user:x; }").is_err());
}

#[test]
fn uwsgi_cache_takes_its_own_zone_key_validity_and_conditions() {
    let dir = std::env::temp_dir().join(format!("twinx-uwsgi-cache-{}", std::process::id()));
    let c = build_text(&format!("http {{ uwsgi_cache_path {}/u levels=1:2 keys_zone=one:1m; uwsgi_cache_key $uri; uwsgi_cache_bypass $arg_a; uwsgi_cache_bypass $arg_b; server {{ listen 127.0.0.1:8080; \
        location /a {{ uwsgi_pass 127.0.0.1:8081; uwsgi_cache one; uwsgi_cache_valid 200 1m; uwsgi_cache_valid 404 1s; uwsgi_no_cache $arg_n; uwsgi_cache_methods POST; uwsgi_cache_min_uses 2; }} location /b {{ uwsgi_pass 127.0.0.1:8081; }} }} }}", dir.display())).unwrap();
    let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
    assert!(a.uwsgi_cache.is_some() && a.uwsgi_cache_key.is_some() && a.uwsgi_cache_valid.len() == 2 && a.proxy_cache.is_none() && a.scgi_cache.is_none());
    assert_eq!((a.uwsgi_cache_bypass.len(), a.uwsgi_no_cache.len(), a.uwsgi_cache_post, a.uwsgi_cache_min_uses), (2, 1, true, 2));
    assert_eq!((b.uwsgi_cache.is_none(), b.uwsgi_cache_key.is_some(), b.uwsgi_no_cache.len(), b.uwsgi_cache_post, b.uwsgi_cache_min_uses), (true, true, 0, false, 1));
    assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_cache two; } }").unwrap_err().contains("\"uwsgi_cache\" zone \"two\" is unknown"));
    assert_eq!(build_text("http { uwsgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
    assert_eq!(build_text("http { uwsgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
    assert!(build_text("http { uwsgi_cache_use_stale off; uwsgi_cache_revalidate on; uwsgi_cache_lock on; uwsgi_cache_max_range_offset 2; }").is_ok());
    assert!(build_text("http { uwsgi_cache_lock_age x; }").is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn scgi_cache_takes_its_own_zone_key_and_validity() {
    let dir = std::env::temp_dir().join(format!("twinx-scgi-cache-{}", std::process::id()));
    let c = build_text(&format!("http {{ scgi_cache_path {} keys_zone=one:1m; scgi_cache_key $uri; server {{ listen 127.0.0.1:8080; \
        location /a {{ scgi_pass 127.0.0.1:8081; scgi_cache one; scgi_cache_valid 200 1m; scgi_buffering off; scgi_request_buffering off; }} location /b {{ scgi_pass 127.0.0.1:8081; }} }} }}", dir.display())).unwrap();
    let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
    assert!(!a.scgi_request_buffering && b.scgi_request_buffering);
    assert!(a.scgi_cache.is_some() && a.scgi_cache_key.is_some() && a.scgi_cache_valid.len() == 1 && a.proxy_cache.is_none());
    assert!(b.scgi_cache.is_none() && b.scgi_cache_key.is_some() && b.scgi_buffering && !a.scgi_buffering);
    assert!(build_text("http { server { listen 127.0.0.1:8080; scgi_cache two; } }").unwrap_err().contains("\"scgi_cache\" zone \"two\" is unknown"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn runtime_cache_fields_keep_their_types() {
    let level = Level::default();
    let _: (&Option<CacheZone>, &Option<Arc<crate::log::Cache>>, &Option<Arc<crate::ofc::Cache>>) = (&level.proxy_cache, &level.log_cache, &level.open_file_cache);
    let _: (&Option<CacheZone>, &Option<CacheZone>, &Option<CacheZone>) = (&level.fastcgi_cache, &level.scgi_cache, &level.uwsgi_cache);
    let _: fn(LevelOf<kind::Plain>) -> [(); 6] = |l| [l.log_cache, l.open_file_cache, l.proxy_cache, l.fastcgi_cache, l.scgi_cache, l.uwsgi_cache];
    assert_eq!(size_of::<LevelOf<kind::Runtime>>(), size_of::<Level>());
    assert!(size_of::<LevelOf<kind::Plain>>() <= size_of::<Level>());
}

#[test]
fn open_log_file_cache_is_built_from_its_plain_value() {
    let args = ["max=3", "inactive=20s", "min_uses=2", "valid=1m"].map(String::from);
    let c = build_text("http { open_log_file_cache max=3 inactive=20s min_uses=2 valid=1m; server { listen 127.0.0.1:8080; } }").unwrap();
    assert_eq!(format!("{:?}", c.servers[0].level.log_cache), format!("{:?}", log_cache_params(&args).unwrap().map(crate::conf::log_build::log_cache_of)));
    assert!(build_text("http { open_log_file_cache max=0; }").unwrap_err().contains("\"open_log_file_cache\" must have \"max\" parameter in t.conf:1"));
}

#[test]
fn open_file_cache_is_built_from_its_plain_value() {
    let args = ["max=10", "inactive=30s"].map(String::from);
    let c = build_text("http { open_file_cache max=10 inactive=30s; server { listen 127.0.0.1:8080; } }").unwrap();
    assert_eq!(format!("{:?}", c.servers[0].level.open_file_cache), format!("{:?}", crate::conf::cache::file_cache_params(&args).unwrap().map(crate::conf::cache_build::file_cache_of)));
    assert!(build_text("http { open_file_cache inactive=10s; }").unwrap_err().contains("\"open_file_cache\" must have the \"max\" parameter in t.conf:1"));
}

#[test]
fn cache_zones_are_built_from_their_plain_values() {
    for name in ["proxy_cache", "fastcgi_cache", "scgi_cache", "uwsgi_cache"] {
        let c = build_text(&format!("http {{ {name}_path c keys_zone=Z:1m; server {{ listen 127.0.0.1:8080; {name} Z; }} }}")).unwrap();
        let l = &c.servers[0].level;
        let got = match name { "proxy_cache" => &l.proxy_cache, "fastcgi_cache" => &l.fastcgi_cache, "scgi_cache" => &l.scgi_cache, _ => &l.uwsgi_cache };
        assert!(matches!(got, Some(CacheZone::Fixed(_))));
        assert_eq!(build_text(&format!("http {{ server {{ {name} N; }} }}")).unwrap_err(), format!("\"{name}\" zone \"N\" is unknown in t.conf:1"));
    }
    let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; server { listen 127.0.0.1:8080; proxy_cache off; } }").unwrap();
    assert!(c.servers[0].level.proxy_cache.is_none());
}

#[test]
fn inheriting_levels_share_one_cache_zone() {
    for name in ["proxy_cache", "fastcgi_cache", "scgi_cache", "uwsgi_cache"] {
        let c = build_text(&format!("events {{ }} http {{ {name} $arg_z; server {{ listen 127.0.0.1:8080; location /a {{ if ($arg_x) {{ return 204; }} limit_except GET {{ deny all; }} location /a/b {{ }} }} location /c {{ {name} $arg_z; }} location /d {{ {name} Z; }} location /e {{ {name} off; }} }} server {{ listen 127.0.0.1:8081; {name} $arg_z; location /f {{ }} }} {name}_path c keys_zone=Z:1m; }}")).unwrap();
        let zone = |l: &Level| match name { "proxy_cache" => &l.proxy_cache, "fastcgi_cache" => &l.fastcgi_cache, "scgi_cache" => &l.scgi_cache, _ => &l.uwsgi_cache }.clone();
        let zones = |l: &Level| match zone(l) { Some(CacheZone::Named(_, _, zones)) => zones, z => panic!("{name}: {z:?}") };
        let (s, t) = (&c.servers[0], &c.servers[1]);
        let http = zones(&s.level);
        assert!(http.contains_key("Z"));
        let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
        let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
        for l in [&s.locations[0].level, &s.locations[1].level, &**inner, &**limited] { assert!(Arc::ptr_eq(&http, &zones(l))) }
        assert!(Arc::ptr_eq(&http, &zones(&s.locations[2].level)));
        let Some(CacheZone::Fixed(fixed)) = zone(&s.locations[3].level) else { panic!("{name}: not fixed") };
        assert!(Arc::ptr_eq(&fixed, &c.caches[0]) && Arc::ptr_eq(&fixed, &http["Z"]));
        assert!(zone(&s.locations[4].level).is_none());
        assert!(Arc::ptr_eq(&zones(&t.level), &zones(&t.locations[0].level)));
    }
}

#[test]
fn inheriting_levels_share_one_fixed_cache_zone() {
    let c = build_text("events { } http { proxy_cache Z; server { listen 127.0.0.1:8080; location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } } } proxy_cache_path c keys_zone=Z:1m; }").unwrap();
    let fixed = |l: &Level| match &l.proxy_cache { Some(CacheZone::Fixed(z)) => z.clone(), z => panic!("{z:?}") };
    let s = &c.servers[0];
    let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&s.level, &s.locations[0].level, &**inner, &**limited] { assert!(Arc::ptr_eq(&c.caches[0], &fixed(l))) }
    assert!(build_text("http { server { proxy_cache $nothing_known; } }").unwrap_err().starts_with("unknown \"nothing_known\" variable"));
}

#[test]
fn inheriting_levels_share_one_open_file_cache() {
    let c = build_text("events { } http { open_file_cache max=10; server { listen 127.0.0.1:8080; location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } location /c { open_file_cache max=10; } location /d { open_file_cache off; } } server { listen 127.0.0.1:8081; open_file_cache max=10; location /e { } } }").unwrap();
    let file_cache = |l: &Level| l.open_file_cache.clone().unwrap();
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let http = file_cache(&s.level);
    let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&s.locations[0].level, &s.locations[1].level, &**inner, &**limited] { assert!(Arc::ptr_eq(&http, &file_cache(l))) }
    assert!(!Arc::ptr_eq(&http, &file_cache(&s.locations[2].level)));
    assert!(s.locations[3].level.open_file_cache.is_none());
    assert!(!Arc::ptr_eq(&http, &file_cache(&t.level)));
    assert!(Arc::ptr_eq(&file_cache(&t.level), &file_cache(&t.locations[0].level)));
}

#[test]
fn inheriting_levels_share_one_open_log_file_cache() {
    let c = build_text("events { } http { open_log_file_cache max=10; server { listen 127.0.0.1:8080; location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } location /c { open_log_file_cache max=10; } location /d { open_log_file_cache off; } } server { listen 127.0.0.1:8081; open_log_file_cache max=10; location /e { } } }").unwrap();
    let log_cache = |l: &Level| l.log_cache.clone().unwrap();
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let http = log_cache(&s.level);
    let Some(Op::If(_, _, inner, _)) = s.locations[0].level.script.first() else { panic!("no if") };
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&s.locations[0].level, &s.locations[1].level, &**inner, &**limited] { assert!(Arc::ptr_eq(&http, &log_cache(l))) }
    assert!(!Arc::ptr_eq(&http, &log_cache(&s.locations[2].level)));
    assert!(s.locations[3].level.log_cache.is_none());
    assert!(!Arc::ptr_eq(&http, &log_cache(&t.level)));
    assert!(Arc::ptr_eq(&log_cache(&t.level), &log_cache(&t.locations[0].level)));
}

type Id = fn(&Level) -> Option<usize>;
type ReadId = fn(&LevelOf<kind::Plain>) -> Option<usize>;

fn with_inner_levels<K: kind::Kind>(servers: &[ServerOf<K>]) -> Vec<&LevelOf<K>> {
    fn add<'a, K: kind::Kind>(level: &'a LevelOf<K>, out: &mut Vec<&'a LevelOf<K>>) {
        out.push(level);
        for op in &level.script {
            if let OpOf::If(_, _, inner, _) = op { add(inner, out) }
        }
        if let Some((_, inner, _)) = &level.limit_except { add(inner, out) }
    }
    let mut out = Vec::new();
    for s in servers {
        add(&s.level, &mut out);
        for l in &s.locations { add(&l.level, &mut out) }
    }
    out
}

fn numbered<K: kind::Kind>(servers: &[ServerOf<K>], id: fn(&LevelOf<K>) -> Option<usize>) -> Vec<Option<usize>> {
    let mut seen = Vec::new();
    with_inner_levels(servers).into_iter().map(|l| id(l).map(|id| seen.iter().position(|s| *s == id).unwrap_or_else(|| { seen.push(id); seen.len() - 1 }))).collect()
}

fn zone_address(zone: &Option<CacheZone>) -> Option<usize> {
    zone.as_ref().map(|z| match z { CacheZone::Fixed(z) => Arc::as_ptr(z) as usize, z => panic!("{z:?}") })
}

fn zone_id(name: &Option<(usize, String)>) -> Option<usize> {
    name.as_ref().filter(|n| n.1 != "off").map(|n| n.0)
}

fn check_levels(main: &[Directive], (id, ids): (ReadId, &[Option<usize>]), (address, addresses): (Id, &[Option<usize>])) {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for analysis in [false, true] {
        let mut notes = Vec::new();
        let read = super::super::read(main, &dir, &crate::host::Os, analysis.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(read.error, Ok(()));
        assert_eq!(numbered(&read.config.servers, id), ids, "analysis {analysis} {main:?}");
        let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(numbered(&c.servers, address), addresses, "analysis {analysis} {main:?}");
    }
}

#[test]
fn shared_values_are_read_into_every_level_and_built_from_there() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("level-host.key"), "k".repeat(32)).unwrap();
    let paths = |m: &str| ["a", "b", "c"].map(|z| format!("{m}_cache_path level_{m}_{z} keys_zone=level_{m}_{z}:1m;")).concat();
    let zones = |m: &str| [format!("{m}_cache level_{m}_a;"), format!("{m}_cache level_{m}_b;"), format!("{m}_cache off;"), format!("{m}_cache level_{m}_c;")];
    let same = |d: &str, off: &str| [d, d, off, d].map(String::from);
    let server_only = |d: &str| [d, "", "", d].map(String::from);
    let fields: [(String, [String; 4], ReadId, Id); 9] = [
        (paths("proxy"), zones("proxy"), |l| zone_id(&l.proxy_cache_name), |l| zone_address(&l.proxy_cache)),
        (paths("fastcgi"), zones("fastcgi"), |l| zone_id(&l.fastcgi_cache_name), |l| zone_address(&l.fastcgi_cache)),
        (paths("scgi"), zones("scgi"), |l| zone_id(&l.scgi_cache_name), |l| zone_address(&l.scgi_cache)),
        (paths("uwsgi"), zones("uwsgi"), |l| zone_id(&l.uwsgi_cache_name), |l| zone_address(&l.uwsgi_cache)),
        (String::new(), same("open_file_cache max=4;", "open_file_cache off;"), |l| l.open_file_cache_params.map(|p| p.0), |l| l.open_file_cache.as_ref().map(|c| Arc::as_ptr(c) as usize)),
        (String::new(), same("open_log_file_cache max=4;", "open_log_file_cache off;"), |l| l.open_log_file_cache.map(|p| p.0), |l| l.log_cache.as_ref().map(|c| Arc::as_ptr(c) as usize)),
        (String::new(), same("resolver 127.0.0.1;", ""), |l| l.resolver_id, |l| l.resolver.as_ref().map(|r| Arc::as_ptr(r) as usize)),
        (String::new(), server_only("quic_host_key level-host.key;"), |l| l.quic_host_key_id, |l| l.quic_host_key.as_ref().map(|k| Arc::as_ptr(k) as usize)),
        (String::new(), server_only("ssl_certificate_cache max=4;"), |l| l.ssl_certificate_cache_id, |l| l.ssl_certificate_cache.as_ref().map(|c| Arc::as_ptr(c) as usize)),
    ];
    for (before, [http, location, off, server], id, address) in fields {
        let inner = "if ($arg_x) { return 204; } limit_except GET { deny all; }";
        let text = format!("events {{ }} http {{ {before} server {{ listen 127.0.0.1:8080; if ($arg_s) {{ return 204; }} location /a {{ {inner} location /a/b {{ }} }} \
            location /c {{ location /c/d {{ {inner} }} {location} }} location /e {{ {inner} {off} location /e/f {{ }} }} location = /g {{ }} location ~ ^/h {{ }} location @i {{ }} }} \
            server {{ listen 127.0.0.1:8081; location /j {{ }} {server} }} server {{ listen 127.0.0.1:8082; }} {http} }}");
        let main = parse(&text, Path::new("t.conf")).unwrap();
        let own = usize::from(!location.is_empty());
        let off = if off.is_empty() { Some(0) } else { None };
        let want = [vec![Some(0); 6], vec![Some(own); 4], vec![off; 4], vec![Some(0); 3], vec![Some(own + 1); 2], vec![Some(0)]].concat();
        check_levels(&main, (id, &want), (address, &want));
    }
}

#[test]
fn passes_limits_and_logs_are_read_into_every_level_and_built_from_there() {
    let some = |ids: [i32; 15]| ids.map(|id| usize::try_from(id).ok());
    let pass = some([-1, -1, 0, 1, 0, 0, -1, -1, -1, 2, -1, -1, -1, -1, -1]);
    let proxy = some([-1, -1, 0, 1, 0, 2, -1, -1, -1, 3, -1, -1, -1, -1, -1]);
    let list = some([0, 0, 1, 1, 1, 1, 1, 1, 1, 2, 0, 0, 0, 3, 3]);
    let access = (some([0, 0, 1, 2, 1, 3, 1, 1, 1, 4, 0, 0, 0, 5, 5]), some([0, 0, 1, 2, 1, -1, 1, 1, 1, -1, 0, 0, 0, 3, 3]));
    let proxied: (ReadId, Id) = (|l| l.proxy_id, |l| l.proxy.as_ref().map(|p| Arc::as_ptr(p) as usize));
    let errors: (ReadId, Id) = (|l| l.error_log_id, |l| l.error_log.last().map(|e| Arc::as_ptr(&e.0) as usize));
    let req = ["a", "b", "c", "d", "e", "f"].map(|z| format!("limit_req_zone $uri zone=level_req_{z}:1m rate=1r/s;")).concat() + " limit_req zone=level_req_a; limit_req zone=level_req_b;";
    let conn = ["a", "b", "c", "d", "e", "f"].map(|z| format!("limit_conn_zone $uri zone=level_conn_{z}:1m;")).concat() + " limit_conn level_conn_a 1; limit_conn level_conn_b 1;";
    let fields: [(&str, [&str; 6], (ReadId, Id), _); 9] = [
        ("", ["", "proxy_pass http://127.0.0.1:9001/u;", "grpc_pass 127.0.0.1:9002;", "proxy_pass http://127.0.0.1:9001;", "scgi_pass 127.0.0.1:9001;", ""], proxied, (proxy, proxy)),
        ("", ["", "uwsgi_pass 127.0.0.1:9001;", "proxy_pass http://$host;", "proxy_pass http://$host;", "proxy_pass http://level_group;", "} upstream level_group { server 127.0.0.1:9003;"], proxied, (proxy, proxy)),
        ("", ["", "fastcgi_pass 127.0.0.1:9001;", "fastcgi_pass 127.0.0.1:9001;", "", "fastcgi_pass $host;", ""], (|l| l.fastcgi_id, |l| l.fastcgi.as_ref().map(|p| Arc::as_ptr(p) as usize)), (pass, pass)),
        ("", ["", "set $memcached_key $uri; memcached_pass 127.0.0.1:9001;", "set $memcached_key $uri; memcached_pass 127.0.0.1:9001;", "", "set $memcached_key $uri; memcached_pass 127.0.0.1:9002;", ""], (|l| l.memcached_id, |l| l.memcached.as_ref().map(|p| Arc::as_ptr(p) as usize)), (pass, pass)),
        ("", [&req, "limit_req zone=level_req_a; limit_req zone=level_req_c burst=2;", "", "", "limit_req zone=level_req_d;", "limit_req zone=level_req_e; limit_req zone=level_req_f;"], (|l| l.limit_req_id, |l| l.limit_req.last().map(|r| Arc::as_ptr(r.zone()) as usize)), (list, list)),
        ("", [&conn, "limit_conn level_conn_a 1; limit_conn level_conn_c 2;", "", "", "limit_conn level_conn_d 1;", "limit_conn level_conn_e 1; limit_conn level_conn_f 1;"], (|l| l.limit_conn_id, |l| l.limit_conn.last().map(|c| Arc::as_ptr(c.zone()) as usize)), (list, list)),
        ("", ["access_log level_a.log; access_log level_b.log;", "access_log level_a.log; access_log level_c.log;", "access_log level_a.log;", "access_log off;", "access_log off;", "access_log level_a.log;"], (|l| l.access_log_id, |l| l.access_log.last().map(|a| Arc::as_ptr(a) as usize)), access),
        ("error_log level_m.log; error_log level_n.log warn;", ["", "error_log level_m.log; error_log level_o.log;", "", "", "error_log level_p.log;", "error_log level_q.log;"], errors, (list, list)),
        ("error_log level_m.log;", ["error_log level_m.log; error_log level_n.log info;", "error_log level_o.log;", "", "", "error_log level_p.log;", "error_log level_q.log;"], errors, (list, list)),
    ];
    for (before, [http, location, inside, except, other, server], (id, address), (ids, addresses)) in fields {
        let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:8080; if ($arg_s) {{ return 204; }} \
            location /a {{ if ($arg_x) {{ {inside} }} if ($arg_y) {{ return 204; }} limit_except GET {{ {except} }} location /a/b {{ if ($arg_z) {{ return 204; }} limit_except GET {{ deny all; }} }} {location} }} \
            location /c {{ {other} }} location = /g {{ }} location ~ ^/h {{ }} location @i {{ }} }} server {{ listen 127.0.0.1:8081; location /j {{ }} {server} }} {http} }} {before}");
        check_levels(&parse(&text, Path::new("t.conf")).unwrap(), (id, &ids), (address, &addresses));
    }
}

#[test]
fn cache_paths_read_plain_zone_specs() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse("events { } http { proxy_cache_path c/ levels=1:2 keys_zone=Z:1m inactive=30s max_size=5m use_temp_path=off; fastcgi_cache_path f keys_zone=F:2m; }", Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    let manager = crate::cache::Manager::default();
    assert_eq!(read.zones["Z"], super::super::cache::CacheZonePlain { path: dir.join("c"), levels: vec![1, 2], size: 1 << 20, inactive: 30, limits: (5 << 20, 0), manager: (manager, manager, false), tag: "proxy" });
    assert_eq!(read.zones["F"], super::super::cache::CacheZonePlain { path: dir.join("f"), levels: Vec::new(), size: 2 << 20, inactive: 600, limits: (u64::MAX, 0), manager: (manager, manager, true), tag: "fastcgi" });
    assert_eq!(read.zones.len(), 2);
}

#[test]
fn every_level_and_the_config_share_one_cache_zone_arc() {
    let c = build_text("events { } http { proxy_cache_path c keys_zone=Z:1m; uwsgi_cache_path u keys_zone=U:1m; proxy_cache Z; server { listen 127.0.0.1:8080; uwsgi_cache U; location /a { proxy_cache $arg_z; } location /b { proxy_cache Z; } } server { listen 127.0.0.1:8081; location /c { } } }").unwrap();
    assert_eq!(c.caches.len(), 2);
    let cached = |tag: &str| c.caches.iter().find(|z| z.tag == tag).unwrap().clone();
    let fixed = |z: &Option<CacheZone>| match z { Some(CacheZone::Fixed(z)) => z.clone(), z => panic!("{z:?}") };
    let (s, t) = (&c.servers[0], &c.servers[1]);
    for l in [&s.level, &s.locations[1].level, &t.level, &t.locations[0].level] { assert!(Arc::ptr_eq(&cached("proxy"), &fixed(&l.proxy_cache))) }
    for l in [&s.level, &s.locations[0].level, &s.locations[1].level] { assert!(Arc::ptr_eq(&cached("uwsgi"), &fixed(&l.uwsgi_cache))) }
    let Some(CacheZone::Named(_, _, zones)) = &s.locations[0].level.proxy_cache else { panic!("not named") };
    assert!(Arc::ptr_eq(&cached("proxy"), &zones["Z"]) && Arc::ptr_eq(&cached("uwsgi"), &zones["U"]));
}

#[test]
fn temp_path_levels_that_do_not_fit_are_refused() {
    let levels = |l: &str| build_text(&format!("http {{ proxy_temp_path temp {l}; }}")).map(drop);
    for l in ["9223372036854775808 9223372036854775808", "18446744073709551615 2", "11", "5 6", "0"] {
        assert_eq!(levels(l), Err("\"proxy_temp_path\" directive invalid value in t.conf:1".into()), "{l}");
    }
    assert_eq!(levels("1 2 3"), Ok(()));
}
