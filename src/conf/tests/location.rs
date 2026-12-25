use super::*;

#[test]
fn sizes_and_error_pages() {
    assert_eq!(size("8k"), Ok(8192));
    assert_eq!(size("1M"), Ok(1 << 20));
    assert_eq!(size("10"), Ok(10));
    assert_eq!(size("1x"), Err("invalid value".into()));
    assert_eq!((size("1g"), offset("1g"), offset("2G")), (Err("invalid value".into()), Ok(1 << 30), Ok(2 << 30)));
    assert_eq!(offset("8589934592g"), Err("invalid value".into()));
}

#[test]
fn redirect_settings_and_alias() {
    let c = build_text(
        "http { absolute_redirect off; server { server_name_in_redirect on; location /i/ { alias /a/; port_in_redirect OFF; \
         location /i/x { root /r; } } location /p/ { proxy_pass http://127.0.0.1:1; } } }",
    )
    .unwrap();
    let s = &c.servers[0];
    assert_eq!((s.level.absolute_redirect, s.level.server_name_in_redirect, s.level.port_in_redirect), (false, true, true));
    let (i, x, p) = (&s.locations[0], &s.locations[1], &s.locations[2]);
    assert_eq!((i.level.alias.as_deref(), i.level.port_in_redirect, i.auto_redirect), (Some(Path::new("/a/")), false, false));
    assert_eq!((x.level.alias.as_deref(), x.level.root.as_path()), (None, Path::new("/r")));
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.root, dir.join("html"));
    assert!(p.auto_redirect);
    let e = build_text("http { absolute_redirect yes; }").unwrap_err();
    assert_eq!(e, "invalid value \"yes\" in \"absolute_redirect\" directive, it must be \"on\" or \"off\" in t.conf:1");
    let c = build_text("http { server { try_files $uri $uri/ =404; location /a/ { alias /b/; location ~ x { } } location ~ y { alias /c; } } }").unwrap();
    let s = &c.servers[0];
    let tf = s.level.try_files.as_deref().unwrap();
    assert_eq!((tf.files.len(), tf.files[0].1, tf.files[1].1, &tf.fallback), (2, false, true, &Fallback::Status(404)));
    let alias_len = |i: usize| (s.locations[i].level.alias_len, s.locations[i].level.try_files.is_none());
    assert_eq!((alias_len(0), alias_len(1), alias_len(2)), ((Some(3), true), (Some(3), true), (None, true)));
    let e = build_text("http { absolute_redirect yes; }").unwrap_err();
    assert_eq!(e, "invalid value \"yes\" in \"absolute_redirect\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn browser_directives_repeat_and_inherit() {
    let c = build_text("http { ancient_browser Lynx; ancient_browser curl; server { modern_browser unlisted; modern_browser_value a; modern_browser_value b; location / { autoindex_exact_size off; autoindex_localtime on; } } }").unwrap();
    let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!(server.browser, location.browser);
    assert_eq!(crate::browser::Browser::value(location.browser.as_deref(), Some("x curl"), false), "1");
    assert_eq!(crate::browser::Browser::value(location.browser.as_deref(), Some("wget"), true), "b");
    assert_eq!((server.autoindex_exact_size, server.autoindex_localtime, location.autoindex_exact_size, location.autoindex_localtime), (true, false, false, true));
    assert!(build_text("http { modern_browser opera 7.x; }").unwrap_err().starts_with("invalid browser version \"7.x\""));
}

#[test]
fn empty_gif_is_only_in_locations_and_not_inherited() {
    let c = build_text("http { server { location / { empty_gif; location /a { } } } }").unwrap();
    let l = &c.servers[0].locations;
    assert!(l[0].level.empty_gif && !l[l[0].children[0]].level.empty_gif);
    assert!(build_text("http { server { empty_gif; } }").is_err());
    assert!(build_text("http { server { location / { empty_gif on; } } }").is_err());
}

#[test]
fn stub_status_is_not_inherited() {
    let c = build_text("http { server { stub_status; location / { } location /s { stub_status on; } } }").unwrap();
    let s = &c.servers[0];
    assert_eq!((s.level.stub_status, s.locations[0].level.stub_status, s.locations[1].level.stub_status), (true, false, true));
    assert!(build_text("http { stub_status; }").is_err());
    assert!(build_text("http { server { stub_status a b; } }").is_err());
}

#[test]
fn file_reading_directives() {
    let c = build_text("events { } http { request_pool_size 4k; server { request_pool_size 112; location / { directio 4k; directio_alignment 512; read_ahead 1m; open_file_cache_events on; } location /o { directio off; read_ahead 0;\nsend_lowat 1k; } } }").unwrap();
    let (top, o) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((top.directio, top.directio_alignment, o.directio, o.directio_alignment, c.servers[0].level.directio), (Some(4096), 512, None, 512, None));
    assert_eq!(c.warnings, ["\"send_lowat\" is not supported, ignored in t.conf:2"]);
    for (conf, err) in [
        ("directio x;", "\"directio\" directive invalid value"),
        ("directio 4k; directio off;", "\"directio\" directive is duplicate"),
        ("directio_alignment 1x;", "\"directio_alignment\" directive invalid value"),
        ("read_ahead 2g;", "\"read_ahead\" directive invalid value"),
        ("open_file_cache_events maybe;", "invalid value \"maybe\" in \"open_file_cache_events\" directive, it must be \"on\" or \"off\""),
        ("send_lowat x;", "\"send_lowat\" directive invalid value"),
        ("request_pool_size 100;", "the pool size must be no less than 112"),
        ("request_pool_size 120;", "the pool size must be a multiple of 16"),
        ("connection_pool_size 96;", "the pool size must be no less than 112"),
        ("connection_pool_size 130;", "the pool size must be a multiple of 16"),
        ("server { location / { request_pool_size 1k; } }", "\"request_pool_size\" directive is not allowed here"),
    ] {
        assert_eq!(build_text(&format!("events {{ }} http {{ {conf} }}")).unwrap_err(), format!("{err} in t.conf:1"), "{conf}");
    }
}

#[test]
fn an_absolute_index_before_the_last_one_is_warned_about_as_nginx_does() {
    let c = build_text("events { } http { index /a.html b.html /c.html; server {\nindex a.html /b.html; location / {\nindex /a /b /c; } } }").unwrap();
    assert_eq!(c.warnings, [
        "only the last index in \"index\" directive should be absolute in t.conf:1",
        "only the last index in \"index\" directive should be absolute in t.conf:3",
        "only the last index in \"index\" directive should be absolute in t.conf:3",
    ]);
}

#[test]
fn an_empty_index_is_refused_naming_the_first_index_before_1_28() {
    let error = |minor: &str, args: &str| twinx_engine::nginx_version::with(twinx_engine::nginx_version::NginxVersion::find(minor).ok(), || build_text(&format!("events {{ }} http {{ server {{ location / {{ index {args}; }} }} }}")).err());
    assert_eq!(error("1.31", "\"\""), Some("index \"\" in \"index\" directive is invalid in t.conf:1".into()));
    assert_eq!(error("1.28", "a.html \"\""), Some("index \"\" in \"index\" directive is invalid in t.conf:1".into()));
    assert_eq!(error("1.27", "a.html \"\""), Some("index \"a.html\" in \"index\" directive is invalid in t.conf:1".into()));
    assert_eq!(error("1.18", "\"\""), Some("index \"\" in \"index\" directive is invalid in t.conf:1".into()));
    assert_eq!(error("1.18", "a.html"), None);
}

#[test]
fn types() {
    let mime = include_str!("../../../conf/mime.types");
    let c = build_text(&format!("http {{ {mime} server {{ location /a {{ types {{ }} }} location /b {{ types {{ a/b X; }} types {{ c/d x y; }} }} }} }}")).unwrap();
    let s = &c.servers[0];
    let get = |l: &Level, ext: &str| l.types.as_ref().map(|t| (t.len(), t.get(ext).cloned()));
    assert_eq!(get(&s.level, "htm"), Some((110, Some("text/html".into()))));
    assert_eq!(get(&s.locations[0].level, "htm"), Some((0, None)));
    assert_eq!(get(&s.locations[1].level, "x"), Some((2, Some("c/d".into()))));
    assert_eq!(c.warnings, [format!("duplicate extension \"x\", content type: \"c/d\", previous content type: \"a/b\" in t.conf:{}", 1 + mime.matches('\n').count())]);
    assert_eq!(build_text(&format!("http {{ {mime} }}")).unwrap().warnings, Vec::<String>::new());
    assert_eq!(build_text("http { types { a/b { } } }").unwrap_err(), "unexpected \"{\" in t.conf:1");
    let c = build_text("http { types { a/b x; c/d X x; }\ntypes { e/f x; } server { location / { types { a/b x; } } } }").unwrap();
    assert_eq!(c.warnings, [
        "duplicate extension \"x\", content type: \"c/d\", previous content type: \"a/b\" in t.conf:1",
        "duplicate extension \"x\", content type: \"c/d\", previous content type: \"c/d\" in t.conf:1",
        "duplicate extension \"x\", content type: \"e/f\", previous content type: \"c/d\" in t.conf:2",
    ]);
    assert_eq!(c.servers[0].level.types.as_ref().and_then(|t| t.get("x").cloned()), Some("e/f".into()));
}

#[test]
fn duplicate_mime_types() {
    let c = build_text("http { gzip_types text/html Text/CSS;\ngzip_types text/css a/b a/b; ssi_types a/b *; ssi_types a/b;\nserver { charset_types TEXT/HTML; location / { sub_filter_types x/y x/y * x/y; addition_types * text/html; } } }").unwrap();
    assert_eq!(c.warnings, [
        "duplicate MIME type \"text/html\" in t.conf:1",
        "duplicate MIME type \"text/css\" in t.conf:2",
        "duplicate MIME type \"a/b\" in t.conf:2",
        "duplicate MIME type \"text/html\" in t.conf:3",
        "duplicate MIME type \"x/y\" in t.conf:3",
    ]);
    let c = build_text("http { gzip_types text/css text/plain; ssi_types *; sub_filter_types text/xml; addition_types a/b; charset_types text/xml; }").unwrap();
    assert_eq!(c.warnings, Vec::<String>::new());
}

#[test]
fn disable_symlinks() {
    let c = build_text("http { disable_symlinks on from=$document_root; server { location / { disable_symlinks if_not_owner; } location /a { } } }").unwrap();
    let (l, a) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((l.disable_symlinks.0, l.disable_symlinks.1.is_some()), (crate::symlinks::IF_NOT_OWNER, false));
    assert_eq!((a.disable_symlinks.0, a.disable_symlinks.1.is_some()), (crate::symlinks::ON, true));
    assert!(build_text("http { disable_symlinks off from=/x; }").unwrap_err().contains("\"from=\" cannot be used with \"off\" parameter"));
    assert!(build_text("http { disable_symlinks yes; }").unwrap_err().contains("invalid parameter \"yes\""));
    assert!(build_text("http { disable_symlinks from=/x; }").unwrap_err().contains("\"disable_symlinks\" must have \"off\", \"on\" or \"if_not_owner\" parameter"));
    assert!(build_text("http { disable_symlinks on off; }").unwrap_err().contains("duplicate parameters \"on off\""));
}

#[test]
fn ssi_value_length_min_file_chunk_and_recycled_buffers() {
    let c = build_text("http { ssi_value_length 4; ssi_min_file_chunk 1k; server { location / { ssi_ignore_recycled_buffers on; } } }").unwrap();
    let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((l.ssi_value_length, l.ssi_ignore_recycled_buffers, inner.ssi_value_length, inner.ssi_ignore_recycled_buffers), (4, false, 4, true));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.ssi_value_length, 256);
    assert_eq!(build_text("http { ssi_value_length x; }").unwrap_err(), "\"ssi_value_length\" directive invalid value in t.conf:1");
    assert_eq!(build_text("http { ssi_min_file_chunk x; }").unwrap_err(), "\"ssi_min_file_chunk\" directive invalid value in t.conf:1");
}

#[test]
fn referer_directives_are_not_allowed_in_http() {
    for d in ["valid_referers none a.com", "referer_hash_max_size 2048", "referer_hash_bucket_size 64"] {
        let name = d.split(' ').next().unwrap();
        assert_eq!(build_text(&format!("http {{ {d}; server {{ }} }}")).unwrap_err(), format!("\"{name}\" directive is not allowed here in t.conf:1"));
        assert!(build_text(&format!("http {{ server {{ {d}; }} }}")).is_ok(), "{d}");
        assert!(build_text(&format!("http {{ server {{ location / {{ {d}; }} }} }}")).is_ok(), "{d}");
    }
}

#[test]
fn none_and_blocked_referers_need_a_valid_referer() {
    let refused = "the \"none\" or \"blocked\" referers are specified in the \"valid_referers\" directive without any valid referer";
    for d in ["none", "blocked", "none blocked", "none ~a", "server_names none; server_name ~a"] {
        assert_eq!(build_text(&format!("http {{ server {{ valid_referers {d}; }} }}")).unwrap_err(), refused, "{d}");
    }
    assert_eq!(build_text("http { server { valid_referers a.com; location / { valid_referers none; } } }").unwrap_err(), refused);
    assert_eq!(build_text("http { server { valid_referers none; valid_referers a..b; } }").unwrap_err(), "invalid hostname or wildcard \"a..b\" in t.conf:1");
    assert_eq!(build_text("http { server { valid_referers a.com;\nvalid_referers a.com; } }").unwrap_err(), "conflicting parameter \"a.com\" in t.conf:2");
    for d in ["~a", "none server_names", "none; valid_referers a.com"] { assert!(build_text(&format!("http {{ server {{ valid_referers {d}; }} }}")).is_ok(), "{d}"); }
}

#[test]
fn server_names_in_valid_referers_conflict_at_the_end_of_http() {
    let conf = |server: &str| build_text(&format!("http {{\nserver {{\n{server}\n}}\n}}"));
    for (server, message) in [
        ("server_name a.com; valid_referers server_names a.com;", "conflicting parameter \"a.com\""),
        ("server_name A.com; valid_referers a.com/x; valid_referers server_names;", "conflicting parameter \"a.com\""),
        ("server_name b.com; server_name c.com a.com; location / { valid_referers a.com server_names; }", "conflicting parameter \"a.com\""),
        ("server_name .a.com; valid_referers server_names *.a.com;", "conflicting parameter \".a.com\""),
        ("server_name a.*; valid_referers server_names a.*;", "conflicting parameter \"a.*\""),
        ("server_name a.com a.com; valid_referers none server_names;", "conflicting parameter \"a.com\""),
        ("valid_referers server_names /x;", "conflicting parameter \"\""),
        ("server_name a..b; valid_referers server_names;", "invalid hostname or wildcard \"a..b\""),
        ("server_name a..b; valid_referers server_names; } server {", "invalid hostname or wildcard \"a..b\""),
    ] {
        assert_eq!(conf(server).unwrap_err(), format!("{message} in t.conf:5"), "{server}");
    }
    for server in ["server_name a.com; valid_referers server_names server_names *.a.com;", "server_name a.com a.com; valid_referers a.com;", "server_name ~a.com; valid_referers server_names a.com;", "valid_referers server_names a.com; } server { server_name a.com;"] {
        assert!(conf(server).is_ok(), "{server}");
    }
}

#[test]
fn types_referer_and_map_hashes() {
    if crate::host::Os.cacheline() != 64 { return }
    let (e46, e47) = ("e".repeat(46), "e".repeat(47));
    assert!(build_text(&format!("http {{ types {{ a/b {e46}; }} server {{ }} }}")).is_ok());
    assert_eq!(build_text(&format!("http {{ types {{ a/b {e47}; }} server {{ }} }}")).unwrap_err(), "could not build types_hash, you should increase types_hash_bucket_size: 64");
    assert!(build_text(&format!("http {{ types_hash_bucket_size 65; types {{ a/b {e47}; }} server {{ }} }}")).is_ok());
    assert!(build_text(&format!("http {{ types {{ a/b {e47}; }} }}")).is_ok());
    assert_eq!(build_text(&format!("http {{ server {{ location / {{ types {{ a/b {e47}; }} }} }} }}")).unwrap_err(), "could not build types_hash, you should increase types_hash_bucket_size: 64");
    assert!(build_text(&format!("http {{ types_hash_bucket_size 128; server {{ location / {{ types {{ a/b {e47}; }} }} }} }}")).is_ok());
    let referers = |pre: &str, names: &str| build_text(&format!("http {{ server {{ location / {{ {pre} valid_referers none blocked {names}; }} }} }}"));
    let refused = "could not build referer_hash, you should increase referer_hash_bucket_size: 64";
    assert!(referers("", &format!("{e46}/path")).is_ok());
    assert_eq!(referers("", &format!("{e47}/path")).unwrap_err(), refused);
    assert_eq!(referers("", &format!(".{e47}")).unwrap_err(), refused);
    assert!(referers("", &format!("~{e47} a")).is_ok());
    assert_eq!(referers("", &format!("*.{e47}")).unwrap_err(), refused);
    assert!(referers("", &format!("*.{e46}.com")).is_ok());
    let c = referers("referer_hash_max_size 1;", "*.a.com *.b.com *.c.com *.d.com").unwrap();
    assert_eq!(c.warnings, ["could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: 64; ignoring referer_hash_bucket_size"]);
    assert_eq!(referers("referer_hash_bucket_size 1k;", "a").unwrap_err(), "\"referer_hash_bucket_size\" directive invalid number in t.conf:1");
    assert!(referers("referer_hash_bucket_size 128;", &e47).is_ok());
    let c = referers("referer_hash_max_size 1;", "a b c d e f g").unwrap();
    assert_eq!(c.warnings, ["could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: 64; ignoring referer_hash_bucket_size"]);
    assert!(referers("", "a b c d e f g").unwrap().warnings.is_empty());
    assert_eq!(build_text(&format!("http {{ server {{ valid_referers server_names; server_name {e47}; }} }}")).unwrap_err(), refused);
    assert_eq!(build_text(&format!("http {{ server {{ location / {{ valid_referers server_names; }} server_name a {e47}; }} }}")).unwrap_err(), refused);
    let c = build_text("http { map_hash_max_size 1; map $uri $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; ~h 8; default 0; } server { } }").unwrap();
    assert_eq!(c.warnings, ["could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size"]);
    assert!(build_text("http { map_hash_max_size 1; map $uri $m { a 1; ~b 2; default 0; } server { } }").unwrap().warnings.is_empty());
}

#[test]
fn a_server_name_with_a_slash_is_warned_about_as_nginx_does() {
    let c = build_text("events { } http { server { server_name a.example/x\n~^/b$ c.example; } }").unwrap();
    assert_eq!(c.warnings, ["server name \"a.example/x\" has suspicious symbols in t.conf:2", "server name \"~^/b$\" has suspicious symbols in t.conf:2"]);
    let c = build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1;\nserver_name a.example/x b.example; } }").unwrap();
    assert_eq!(c.warnings, ["server name \"a.example/x\" has suspicious symbols in t.conf:2"]);
}

#[test]
fn server_names_hash() {
    if crate::host::Os.cacheline() != 64 { return }
    let two = |pre: &str, name: &str| build_text(&format!("http {{ {pre} server {{ listen 127.0.0.1:8080; server_name {name}; }} server {{ listen 127.0.0.1:8080; server_name b; }} }}"));
    let refused = "could not build server_names_hash, you should increase server_names_hash_bucket_size: 64";
    let (n46, n47) = ("a".repeat(46), "a".repeat(47));
    assert!(two("", &n46).unwrap().warnings.is_empty());
    assert_eq!(two("", &n47).unwrap_err(), refused);
    assert_eq!(two("server_names_hash_bucket_size 32;", &n47).unwrap_err(), refused);
    assert!(two("server_names_hash_bucket_size 65;", &"a".repeat(110)).is_ok());
    assert_eq!(two("server_names_hash_bucket_size 65;", &"a".repeat(111)).unwrap_err(), refused.replace("64", "128"));
    assert!(two("", &format!(".{n46}")).is_ok());
    assert_eq!(two("", &format!(".{n47}")).unwrap_err(), refused);
    assert_eq!(two("", &format!("*.{}", "a".repeat(60))).unwrap_err(), refused);
    assert_eq!(two("", &format!("{n47}.*")).unwrap_err(), refused);
    assert!(two("", &format!("~^{n47}$")).is_ok());
    assert!(build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; server_name {n47}; }} }}")).is_ok());
    assert!(build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; server_name {n47}; }} server {{ listen 127.0.0.1:8081; }} }}")).is_ok());
    assert_eq!(two("server_names_hash_max_size 0;", "a").unwrap_err(), "could not build server_names_hash, you should increase server_names_hash_max_size: 0");
    assert_eq!(two("server_names_hash_bucket_size 65536;", "a").unwrap_err(), "could not build server_names_hash, too large server_names_hash_bucket_size: 65536");
    let c = two("server_names_hash_max_size 1;", "a c d e f g").unwrap();
    assert_eq!(c.warnings, ["could not build optimal server_names_hash, you should increase either server_names_hash_max_size: 1 or server_names_hash_bucket_size: 64; ignoring server_names_hash_bucket_size"]);
    assert!(two("server_names_hash_max_size 2;", "a c").unwrap().warnings.is_empty());
    assert_eq!(two("server_names_hash_max_size +2;", "a").unwrap_err(), "\"server_names_hash_max_size\" directive invalid number in t.conf:1");
    assert_eq!(two("server_names_hash_bucket_size 1k;", "a").unwrap_err(), "\"server_names_hash_bucket_size\" directive invalid number in t.conf:1");
    let stream = |pre: &str, name: &str| build_text(&format!("stream {{ {pre} server {{ listen 127.0.0.1:8090; server_name {name}; return x; }} server {{ listen 127.0.0.1:8090; server_name b; return x; }} }}"));
    assert!(stream("", &n46).is_ok());
    assert_eq!(stream("", &n47).unwrap_err(), refused);
    assert_eq!(stream("server_names_hash_max_size 0;", "a").unwrap_err(), "could not build server_names_hash, you should increase server_names_hash_max_size: 0");
    assert_eq!(stream("server_names_hash_bucket_size 1k;", "a").unwrap_err(), "\"server_names_hash_bucket_size\" directive invalid number in t.conf:1");
}

#[test]
fn hash_errors_in_nginx_order() {
    let two = "server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8080; }";
    assert_eq!(build_text(&format!("http {{ server_names_hash_max_size 0; types_hash_max_size 0; {two} }}")).unwrap_err(), "could not build types_hash, you should increase types_hash_max_size: 0");
    assert_eq!(build_text("http { map_hash_max_size 0; types_hash_max_size 0; map $uri $m { a 1; } server { } }").unwrap_err(), "could not build map_hash, you should increase map_hash_max_size: 0");
    assert_eq!(build_text("http { proxy_headers_hash_max_size 0; server { referer_hash_max_size 0; valid_referers a.com; } }").unwrap_err(), "could not build referer_hash, you should increase referer_hash_max_size: 0");
    assert_eq!(build_text("http { types_hash_max_size 0; server { types_hash_max_size 1024; referer_hash_max_size 0; valid_referers a.com; } server { } }").unwrap_err(), "could not build types_hash, you should increase types_hash_max_size: 0");
    assert_eq!(build_text("http { variables_hash_max_size 0; proxy_headers_hash_max_size 0; server { } }").unwrap_err(), "could not build proxy_headers_hash, you should increase proxy_headers_hash_max_size: 0");
    assert_eq!(build_text(&format!("http {{ server_names_hash_max_size 0; variables_hash_max_size 0; {two} }}")).unwrap_err(), "could not build variables_hash, you should increase variables_hash_max_size: 0");
}

#[test]
fn hash_init_as_nginx() {
    if crate::host::Os.cacheline() != 64 { return }
    assert_eq!(hash_init(&crate::host::Os, "h", &[Some("a")], 1, 64), Ok(None));
    assert_eq!(hash_init(&crate::host::Os, "h", &[Some("a"), None, None, None, None], 1, 64), Ok(None));
    let warned = "could not build optimal h, you should increase either h_max_size: 1 or h_bucket_size: 64; ignoring h_bucket_size";
    assert_eq!(hash_init(&crate::host::Os, "h", &[Some("a"), Some("b"), Some("c"), Some("d")], 1, 64), Ok(Some(warned.to_string())));
    let many: Vec<String> = (0..5000).map(|i| format!("k{i}")).collect();
    let keys: Vec<Option<&str>> = many.iter().map(|k| Some(k.as_str())).collect();
    assert_eq!(hash_init(&crate::host::Os, "h", &keys, 1, 64).unwrap_err(), "could not build h, you should increase h_max_size: 1");
    let mut wildcards = HashKeys::default();
    ["*.a.com", ".b.com", "www.c.*", "b.com", ".a.com", "*.b.com", "d.com", ".d.com"].iter().for_each(|k| wildcards.add(k, true));
    assert_eq!(wildcards.exact, ["d.com"]);
    assert_eq!(wildcards.head, [b"com.a.".to_vec(), b"com.b".to_vec()]);
    assert_eq!(wildcards.tail, [b"www.c".to_vec()]);
    let c = build_text("http { proxy_headers_hash_max_size 1; server { } }").unwrap();
    assert!(c.warnings.iter().all(|w| w.starts_with("could not build optimal proxy_headers_hash")) && c.warnings.len() == 2);
    let warned = |text: &str| build_text(&format!("http {{ proxy_cache_path c keys_zone=Z:1m; {text} }}")).unwrap().warnings.len();
    assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_cache Z; server { }"), 3);
    assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_cache Z; server { } server { }"), 5);
    assert_eq!(warned("proxy_headers_hash_max_size 1; server { proxy_cache Z; } server { proxy_cache Z; }"), 5);
    assert_eq!(warned("proxy_headers_hash_max_size 1; server { } server { proxy_cache Z; } server { proxy_cache Z; }"), 6);
    assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; proxy_cache Z; server { } server { }"), 3);
    assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; server { proxy_cache Z; } server { proxy_cache Z; }"), 3);
    assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; server { } server { proxy_cache Z; } server { proxy_cache Z; }"), 4);
    let second = "server { } server { proxy_headers_hash_max_size 0; }";
    assert_eq!(build_text(&format!("http {{ {second} }}")).unwrap_err(), "could not build proxy_headers_hash, you should increase proxy_headers_hash_max_size: 0");
    assert!(build_text(&format!("http {{ proxy_set_header X 1; {second} }}")).is_ok());
    assert_eq!(warned("server { location / { proxy_headers_hash_max_size 1; proxy_cache Z; } }"), 1);
    assert_eq!(warned("server { location / { proxy_headers_hash_max_size 1; proxy_cache off; } }"), 0);
    assert_eq!(warned("proxy_cache Z; server { location / { proxy_headers_hash_max_size 1; } }"), 0);
    assert_eq!(warned("proxy_cache Z; server { location / { proxy_headers_hash_max_size 1; proxy_store on; } }"), 0);
    assert_eq!(warned("server { proxy_cache Z; location / { proxy_headers_hash_max_size 1; proxy_set_header X 1; } }"), 2);
    assert_eq!(build_text(&format!("http {{ server {{ set ${} 1; }} }}", "v".repeat(47))).unwrap_err(), "could not build variables_hash, you should increase variables_hash_bucket_size: 64");
    assert_eq!(build_text("http { map_hash_bucket_size 1k; }").unwrap_err(), "\"map_hash_bucket_size\" directive invalid number in t.conf:1");
    assert_eq!(build_text(&format!("stream {{ map $remote_addr ${} {{ default 1; }} }}", "v".repeat(47))).unwrap_err(), "could not build variables_hash, you should increase variables_hash_bucket_size: 64");
    assert_eq!(build_text("stream { variables_hash_max_size 0; }").unwrap_err(), "could not build variables_hash, you should increase variables_hash_max_size: 0");
    assert_eq!(build_text("stream { variables_hash_bucket_size 65536; }").unwrap_err(), "could not build variables_hash, too large variables_hash_bucket_size: 65536");
    assert_eq!(build_text(&format!("stream {{ map $remote_addr $m {{ {} 1; }} }}", "k".repeat(47))).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
    assert_eq!(build_text("stream { map_hash_max_size 0; map $remote_addr $m { a 1; } }").unwrap_err(), "could not build map_hash, you should increase map_hash_max_size: 0");
    let c = build_text("stream { map_hash_max_size 1; map $remote_addr $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; } }").unwrap();
    assert_eq!(c.warnings, ["could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size"]);
    assert_eq!(build_text(&format!("http {{ map $uri $m {{ /{} 1; }} map_hash_bucket_size 128; server {{ }} }}", "a".repeat(50))).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
    assert_eq!(build_text("http { map $uri $m { /a 1; } map_hash_max_size 4096; }").unwrap_err(), "\"map_hash_max_size\" directive is duplicate in t.conf:1");
    assert_eq!(build_text(&format!("stream {{ map $remote_addr $m {{ {} 1; }} map_hash_bucket_size 128; }}", "k".repeat(50))).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
    assert_eq!(build_text("stream { map $remote_addr $m { a 1; } map_hash_bucket_size 128; }").unwrap_err(), "\"map_hash_bucket_size\" directive is duplicate in t.conf:1");
    assert_eq!(build_text("stream { variables_hash_max_size +1; }").unwrap_err(), "\"variables_hash_max_size\" directive invalid number in t.conf:1");
    let optimal = |max: u64, bucket: u64| format!("could not build optimal variables_hash, you should increase either variables_hash_max_size: {max} or variables_hash_bucket_size: {bucket}; ignoring variables_hash_bucket_size");
    assert_eq!(build_text("http { variables_hash_max_size 740; }").unwrap().warnings, [optimal(740, 64)]);
    assert!(build_text("http { variables_hash_max_size 741; }").unwrap().warnings.is_empty());
    assert_eq!(build_text("stream { variables_hash_max_size 249; }").unwrap().warnings, [optimal(249, 64)]);
    assert!(build_text("stream { variables_hash_max_size 250; }").unwrap().warnings.is_empty());
    let sets: String = (1..=300).map(|i| format!("set $v{i:03}{} 1; ", "v".repeat(196))).collect();
    let refused = refuse_text(&format!("http {{ variables_hash_bucket_size 256; variables_hash_max_size 1; server {{ {sets}}} }}"));
    assert_eq!(refused, Refused { error: "could not build variables_hash, you should increase variables_hash_max_size: 1".to_string(), warnings: vec![optimal(1, 256)] });
}

#[test]
fn a_map_hash_error_comes_before_a_buffer_error_and_other_hash_errors_after() {
    if crate::host::Os.cacheline() != 64 { return }
    let name = "e".repeat(62);
    let buffers = "location / { proxy_pass http://127.0.0.1:9000; proxy_buffer_size 64k; proxy_buffers 2 4k; }";
    let busy = "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer in t.conf:6";
    let map = format!("map_hash_bucket_size 32;\nmap $host $x {{ {name} 1; }}\n");
    assert_eq!(build_text(&format!("http {{\nserver {{ listen 8080; {buffers} }}\n{map}\n\n}}")).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
    assert_eq!(build_text(&format!("http {{\n{map}server {{ listen 8080; {buffers} }}\n\n}}")).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
    assert_eq!(build_text(&format!("http {{\nvariables_hash_max_size 0;\nserver {{ listen 8080; {buffers} }}\n\n\n}}")).unwrap_err(), busy);
    let two = format!("server_names_hash_bucket_size 3;\nserver {{ listen 127.0.0.1:8080; server_name {name}; {buffers} }}\nserver {{ listen 127.0.0.1:8080; server_name b; }}\n\n");
    assert_eq!(build_text(&format!("http {{\n{two}}}")).unwrap_err(), busy);
}

#[test]
fn several_buffer_errors_are_reported_module_by_module_over_all_servers() {
    let bad = |m: &str| format!("location /{m} {{ {m}_buffer_size 64k; {m}_buffers 2 4k; }}");
    let busy = |m: &str, line: u32| format!("\"{m}_busy_buffers_size\" must be less than the size of all \"{m}_buffers\" minus one buffer in t.conf:{line}");
    let two = |a: &str, b: &str| build_text(&format!("http {{\nserver {{ listen 8080; {} }}\nserver {{ listen 8081; {} }}\n}}", bad(a), bad(b))).unwrap_err();
    assert_eq!(two("fastcgi", "proxy"), busy("proxy", 4));
    assert_eq!(two("scgi", "uwsgi"), busy("uwsgi", 4));
    assert_eq!(two("uwsgi", "fastcgi"), busy("fastcgi", 4));
    assert_eq!(build_text(&format!("http {{\nserver {{ listen 8080; {} {} }}\n}}", bad("scgi"), bad("uwsgi"))).unwrap_err(), busy("uwsgi", 3));
}
