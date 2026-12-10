use super::*;

#[test]
fn proxy_request_buffering() {
    let c = build_text("http { proxy_request_buffering off; server { location /a { } location /b { proxy_request_buffering on; } } }").unwrap();
    let on: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_request_buffering).collect();
    assert_eq!(on, [false, true]);
    assert!(build_text("http { proxy_request_buffering 1; }").is_err());
    let c = build_text("http { proxy_http_version 1.1; server { location /a { proxy_http_version 1.0; } location /b { } } }").unwrap();
    let v: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_http_11).collect();
    assert_eq!(v, [false, true]);
    let c = build_text("http { proxy_http_version 2; server { location /a { proxy_http_version 1.1; } location /b { } } }").unwrap();
    let v: Vec<_> = c.servers[0].locations.iter().map(|l| (l.level.proxy_http_11, l.level.proxy_h2)).collect();
    assert_eq!(v, [(true, false), (true, true)]);
    let c = build_text("http { proxy_pass_trailers on; server { location /a { proxy_pass_trailers off; } location /b { } } }").unwrap();
    let v: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_pass_trailers).collect();
    assert_eq!(v, [false, true]);
    assert!(build_text("http { proxy_http_version 3; }").unwrap_err().starts_with("invalid value \"3\" in \"proxy_http_version\" directive, it must be \"1.0\", \"1.1\" or \"2\""));
}

#[test]
fn proxy_upstream_and_body_settings() {
    let c = build_text(
        "http { upstream u { server 127.0.0.1:8082 backup; server 127.0.0.1:8081 weight=2; } \
         client_max_body_size 1k; server { listen 127.0.0.1:8080; add_header X a; add_trailer T b; \
         location /a { add_trailer U c always; proxy_pass http://u/x; client_body_buffer_size 2k; client_body_in_file_only on; } \
         location /b { proxy_pass http://127.0.0.1:8083; error_page 404 =301 http://e/; } } }",
    )
    .unwrap();
    let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    let p = a.proxy.as_ref().unwrap();
    assert_eq!((p.host.as_str(), p.uri.as_deref()), ("u", Some("/x")));
    let addrs: Vec<String> = p.upstream.peers.iter().map(|p| format!("{} {} {}", p.addr, p.weight, p.backup)).collect();
    assert_eq!(addrs, vec!["127.0.0.1:8082 1 true", "127.0.0.1:8081 2 false"]);
    assert_eq!((a.max_body, a.body_buffer, a.body_in_file_only, a.body_clean), (1024, 2048, true, false));
    assert_eq!(a.add_header[0].0, "X");
    assert_eq!((a.add_trailer[0].0.as_str(), a.add_trailer[0].2, b.add_trailer[0].0.as_str()), ("U", true, "T"));
    assert_eq!(b.proxy.as_ref().unwrap().host, "127.0.0.1:8083");
    assert_eq!((b.error_page[0].codes.clone(), b.error_page[0].status), (vec![404], Some(301)));
    assert_eq!(b.body_buffer, 16384);
    let e = build_text("http { server { expires modified 1h; location / { expires $arg_e; } } }").unwrap();
    assert!(e.servers[0].level.expires.is_some() && e.servers[0].locations[0].level.expires.is_some());
    let e = build_text("http { expires bad; }").unwrap_err();
    assert_eq!(e, "invalid value \"bad\" in t.conf:1");
}

#[test]
fn proxy_busy_buffers_size() {
    assert_eq!(build_text("http { proxy_busy_buffers_size 20k; server { } }").unwrap().servers[0].level.proxy_busy_buffers_size, Some(20480));
    assert!(build_text("http { proxy_busy_buffers_size x; server { } }").is_err());
}

#[test]
fn proxy_hide_header_inherits_as_a_whole() {
    let c = build_text("http { proxy_hide_header X-A; server { location /a { proxy_hide_header X-B; proxy_hide_header x-c; } location /b { } } }").unwrap();
    let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((a.proxy_hide_header.clone(), b.proxy_hide_header.clone()), (vec!["x-b".to_string(), "x-c".into()], vec!["x-a".to_string()]));
}

#[test]
fn proxy_pass_header_inherits_as_a_whole() {
    let c = build_text("http { proxy_pass_header Date; server { location /a { proxy_pass_header X-Pad; proxy_pass_header server; } location /b { proxy_hide_header X-B; } } }").unwrap();
    let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((a.proxy_pass_header.clone(), b.proxy_pass_header.clone()), (vec!["x-pad".to_string(), "server".into()], vec!["date".to_string()]));
}

#[test]
fn proxy_socket_options() {
    let c = build_text("http { proxy_socket_keepalive on; proxy_ignore_client_abort on; proxy_ssl_protocols TLSv1.2; server { location /a { proxy_socket_keepalive off; proxy_ssl_protocols TLSv1 TLSv1.3; } location /b { } } }").unwrap();
    let l = &c.servers[0].locations;
    let of = |l: &Location| (l.level.proxy_socket_keepalive, l.level.proxy_ignore_client_abort, l.level.proxy_ssl.protocols);
    assert_eq!((of(&l[0]), of(&l[1])), ((false, true, [false, true]), (true, true, [true, false])));
    assert_eq!(build_text("http { proxy_ssl_protocols TLSv2; }").unwrap_err(), "invalid value \"TLSv2\" in t.conf:1");
    assert!(build_text("http { proxy_socket_keepalive yes; }").is_err());
}

#[test]
fn checks_proxy_buffers() {
    assert!(build_text("http { server { proxy_buffer_size 128; proxy_buffers 4 128; location / { proxy_buffers 8 4k; } } }").is_ok());
    for v in ["0 4k", "x 4k", "+4 4k", "4 0", "4 x"] {
        assert_eq!(build_text(&format!("http {{ proxy_buffers {v}; }}")).unwrap_err(), "\"proxy_buffers\" directive invalid value in t.conf:1");
    }
}

#[test]
fn checks_proxy_buffering() {
    assert!(build_text("http { server { location / { proxy_buffer_size 512; proxy_buffering off; } } }").is_ok());
    let c = build_text("http { server { location /a { proxy_buffer_size 8k; } location /b { } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| (l.level.proxy_buffer_size, l.level.proxy_http_11)).collect::<Vec<_>>(), [(8192, true), (4096, true)]);
    for name in ["proxy_buffer_size", "proxy_busy_buffers_size", "proxy_temp_file_write_size", "proxy_max_temp_file_size"] {
        for v in ["5x", "1g", "-1", "''"] { assert_eq!(build_text(&format!("http {{ {name} {v}; }}")).unwrap_err(), format!("\"{name}\" directive invalid value in t.conf:1")); }
    }
    assert!(build_text("http { proxy_max_temp_file_size 0; server { proxy_max_temp_file_size 4k; } }").is_ok());
    assert!(build_text("http { proxy_buffering of; }").is_err());
    assert!(build_text("http { proxy_ignore_client_abort on; server { location / { proxy_ignore_client_abort off; } } }").is_ok());
    assert!(build_text("http { proxy_ignore_client_abort yes; }").is_err());
    let c = build_text("http { fastcgi_ignore_client_abort on; server { location /a { fastcgi_ignore_client_abort off; } location /b { } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| (l.level.fastcgi_ignore_client_abort, l.level.proxy_ignore_client_abort)).collect::<Vec<_>>(), [(false, false), (true, false)]);
    assert!(build_text("http { fastcgi_ignore_client_abort yes; }").is_err());
    let c = build_text("http { proxy_buffers 4 8k; server { location /a { proxy_buffering off; proxy_busy_buffers_size 16k; } location /b { proxy_buffers 16 2k; } location /c { proxy_buffering on; } } }").unwrap();
    let settings: Vec<_> = c.servers[0].locations.iter().map(|l| (l.level.proxy_buffering, l.level.proxy_buffers, l.level.proxy_busy_buffers_size)).collect();
    assert_eq!(settings, [(false, (4, 8192), Some(16384)), (true, (16, 2048), None), (true, (4, 8192), None)]);
    let c = build_text("http { server { location / { } } }").unwrap();
    assert_eq!((c.servers[0].locations[0].level.proxy_buffering, c.servers[0].locations[0].level.proxy_buffers), (true, (8, 4096)));
}

#[test]
fn checks_merged_proxy_buffers() {
    const TWO: &str = "there must be at least 2 \"proxy_buffers\"";
    const BUSY: &str = "\"proxy_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
    const ALL: &str = "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer";
    const WRITE: &str = "\"proxy_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
    const MAX: &str = "\"proxy_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
    for (http, want) in [
        ("server { proxy_buffers 1 4k; }", TWO),
        ("proxy_buffers 1 4k; server { }", TWO),
        ("server { proxy_buffers 2 4k; }", ALL),
        ("server { proxy_buffer_size 8k; proxy_busy_buffers_size 4k; }", BUSY),
        ("server { proxy_busy_buffers_size 0; }", BUSY),
        ("server { proxy_busy_buffers_size 28673; }", ALL),
        ("server { proxy_temp_file_write_size 4095; }", WRITE),
        ("server { proxy_max_temp_file_size 4095; }", MAX),
        ("proxy_busy_buffers_size 8k; server { location / { location /a { proxy_buffers 2 8k; } } location /b { proxy_buffer_size 16k; } }", BUSY),
        ("proxy_buffers 8 16k; server { proxy_max_temp_file_size 8k; location / { proxy_temp_file_write_size 8k; } }", MAX),
        ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1; proxy_buffers 1 4k; }", TWO),
        ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1; }", BUSY),
        ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1m; }", ALL),
        ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; }", WRITE),
        ("server { proxy_buffers 1 4k; } server { proxy_buffers 0 4k; }", "\"proxy_buffers\" directive invalid value in t.conf:1"),
    ] {
        assert_eq!(build_text(&format!("http {{ {http} }}")).err().as_deref(), Some(want), "{http}");
        let (http, want) = (http.replace("proxy_", "fastcgi_"), want.replace("proxy_", "fastcgi_"));
        assert_eq!(build_text(&format!("http {{ {http} }}")).err(), Some(want), "{http}");
    }
    for http in ["proxy_buffers 1 4k;", "proxy_buffers 1 4k; server { proxy_buffers 3 4k; }", "proxy_buffer_size 0; server { }", "server { proxy_buffers 2 8k; proxy_busy_buffers_size 8k; proxy_temp_file_write_size 8k; proxy_max_temp_file_size 8k; }"] {
        assert!(build_text(&format!("http {{ {http} }}")).is_ok(), "{http}");
    }
    for d in ["proxy_buffer_size 4k;", "proxy_buffers 8 4k;", "proxy_busy_buffers_size 8k;", "proxy_temp_file_write_size 8k;", "proxy_max_temp_file_size 8k;", "proxy_temp_path /t;"] {
        let name = d.split(' ').next().unwrap();
        assert_eq!(build_text(&format!("http {{ {d}\n{d} }}")).unwrap_err(), format!("\"{name}\" directive is duplicate in t.conf:2"));
        assert!(build_text(&format!("http {{ {d} server {{ {d} location / {{ {d} }} }} }}")).is_ok());
    }
}

#[test]
fn gzip_and_proxy_headers() {
    let c = build_text(
        "http { proxy_set_header X $uri; gzip_http_version 1.0; server { default_type a/b; gunzip on; gzip_vary on; gzip_types text/plain; \
         location /a { gzip on; gzip_static always; proxy_set_header Y 1; proxy_set_header Z ''; } location /b { gzip_static on; } } }",
    )
    .unwrap();
    let s = &c.servers[0];
    let (a, b) = (&s.locations[0].level, &s.locations[1].level);
    assert_eq!((s.level.default_type.as_str(), s.level.gunzip, s.level.gzip_vary, s.level.gzip_http_11), ("a/b", true, true, false));
    assert_eq!((a.gzip_static, b.gzip_static, s.level.gzip_static), (Some(true), Some(false), None));
    assert_eq!((a.gzip, s.level.gzip, b.gzip_types.clone()), (true, false, vec!["text/plain".to_string()]));
    let names = |l: &Level| l.proxy_set_header.iter().map(|h| h.0.clone()).collect::<Vec<_>>();
    assert_eq!((names(a), names(b)), (vec!["Y".to_string(), "Z".to_string()], vec!["X".to_string()]));
    let e = build_text("http { gzip_static yes; }").unwrap_err();
    assert_eq!(e, "invalid value \"yes\" in \"gzip_static\" directive, it must be \"on\", \"off\" or \"always\" in t.conf:1");
    assert_eq!(build_text("http { gzip_http_version 2; }").unwrap_err(), "invalid value \"2\" in t.conf:1");
}

#[test]
fn proxy_bind_values() {
    assert!(build_text("http { proxy_bind 127.0.0.2; server { location / { proxy_bind off; } location /v { proxy_bind $arg_b transparent; } } }").is_ok());
    assert_eq!(build_text("http { proxy_bind localhost; }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
    assert_eq!(build_text("http { proxy_bind 127.0.0.1 x; }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
    let c = build_text("stream { proxy_bind 127.0.0.2; server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; } server { listen 127.0.0.1:9001; proxy_pass 127.0.0.1:1; proxy_bind off; } server { listen 127.0.0.1:9002; proxy_pass 127.0.0.1:1; proxy_bind $remote_addr transparent; } }").unwrap();
    assert_eq!(c.stream.iter().map(|s| s.bind.clone()).collect::<Vec<_>>(), [Some((vec![crate::stream_proxy::Piece::Text("127.0.0.2".into())], false)), None, Some((vec![crate::stream_proxy::Piece::Var("remote_addr".into())], true))]);
    assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_bind localhost; } }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
    assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_bind 127.0.0.1 x; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
    assert_eq!(local_addr("127.0.0.2"), Some("127.0.0.2:0".parse().unwrap()));
    assert_eq!(local_addr("127.0.0.2:8000"), Some("127.0.0.2:8000".parse().unwrap()));
    assert_eq!(local_addr("::1"), Some("[::1]:0".parse().unwrap()));
    assert_eq!(local_addr("[::1]"), Some("[::1]:0".parse().unwrap()));
    assert_eq!(local_addr("[::1]:81"), Some("[::1]:81".parse().unwrap()));
    assert_eq!(local_addr("127.0.0.1:x"), None);
}

#[test]
fn runtime_proxy_field_keeps_its_type() {
    let level = Level::default();
    let _: &Option<Arc<Proxy>> = &level.proxy;
    let _: Option<Box<Pass>> = <kind::Plain as kind::Kind>::Proxy::default();
    assert_eq!(size_of::<LevelOf<kind::Runtime>>(), size_of::<Level>());
    assert!(size_of::<LevelOf<kind::Plain>>() <= size_of::<Level>());
}

#[test]
fn passes_are_built_and_recorded_by_directive() {
    let mut b = Builder { prefix: Path::new("/p"), host: &crate::host::Os, analysis: false, unread: false, notes: Default::default(), formats: HashMap::new(), logs: HashMap::new(), buffers: HashMap::new(), upstreams: HashMap::new(), zones: HashMap::new(), implicit: Default::default(), errors: Vec::new(), temp_paths: Vec::new(), location: "/l/".into(), location_no_uri: false, listens: HashMap::new(), ssl_zones: HashMap::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_logs: Default::default(), stream_maps: Vec::new(), stream_tables: Default::default(), stream_groups: Vec::new(), stream_conn_zones: Vec::new(), streams: Vec::new(), mails: Vec::new(), resolvers: HashMap::new(), quic_keys: HashMap::new(), passes: HashMap::new(), limits: Default::default(), access_logs: HashMap::new(), error_logs: HashMap::new(), cert_caches: HashMap::new(), clients: Vec::new(), stream_clients: 0, names: crate::vars::Names::default(), set: Vec::new(), skips: Skips::new(), geoip: None, journal: Vec::new(), thread_pools: Vec::new(), later: Vec::new() };
    b.upstreams.insert("grp".into(), crate::conf::upstream::HttpUpstream::default());
    let directive = |target: &str| Directive { name: "x_pass".into(), args: vec![target.to_string()], block: None, at: "t.conf:1".into() };
    let targets = [(PassModule::Proxy, "http://grp/a"), (PassModule::Proxy, "https://127.0.0.1:8081"), (PassModule::Proxy, "http://unix:/tmp/s:/x"), (PassModule::Proxy, "http://$host"), (PassModule::Grpc, "grpcs://127.0.0.1:8082"), (PassModule::Grpc, "$host"), (PassModule::Uwsgi, "suwsgi://127.0.0.1:8083"), (PassModule::Scgi, "127.0.0.1:8084"), (PassModule::Fastcgi, "127.0.0.1:9000"), (PassModule::Memcached, "127.0.0.1:11211")];
    let mut groups = Vec::new();
    for (module, target) in targets {
        let old = b.pass(module, target);
        let d = directive(target);
        let built = b.record_pass(module, &d);
        assert_eq!(format!("{built:?}"), format!("{old:?}"));
        let id = std::ptr::from_ref(&d) as usize;
        groups.push(b.passes[&id].group.clone());
        let rebuilt = build_passes(HashMap::from([(id, b.passes[&id].clone())]), &build_upstreams(b.upstreams.clone()), &build_implicit(b.implicit.borrow().clone()));
        let (r, o) = (&rebuilt[&id], old.as_ref().unwrap());
        assert_eq!(format!("{:?}", (&r.host, r.ssl, &r.uri, &r.url, r.grpc)), format!("{:?}", (&o.host, o.ssl, &o.uri, &o.url, o.grpc)));
        assert_eq!(format!("{:?}", b.default_redirect(&PassFacts::of(&built.unwrap()))), format!("{:?}", b.default_redirect(&PassFacts::of(&old.unwrap()))));
    }
    let implicit = |key: &str| PassGroup::Implicit(key.into());
    assert_eq!(groups, [PassGroup::Named("grp".into()), implicit("127.0.0.1:8081"), PassGroup::Unix(Addr::Unix(Path::new("/tmp/s").into())), PassGroup::Variable, implicit("127.0.0.1:8082"), PassGroup::Variable, implicit("127.0.0.1:8083"), implicit("127.0.0.1:8084"), implicit("127.0.0.1:9000"), implicit("127.0.0.1:11211")]);
    let errors = [(PassModule::Proxy, "ftp://x", "invalid URL prefix in \"ftp://x\""), (PassModule::Proxy, "http://127.0.0.1:0", "invalid port in upstream \"127.0.0.1:0\""), (PassModule::Grpc, "127.0.0.1:1/x", "invalid host in upstream \"127.0.0.1:1/x\"")];
    for (module, target, error) in errors {
        assert_eq!(b.pass(module, target).unwrap_err(), error);
        assert_eq!(b.record_pass(module, &directive(target)).unwrap_err(), error);
    }
    assert_eq!(build_text("http { server { location / { proxy_pass ftp://x; } } }").unwrap_err(), "invalid URL prefix in \"ftp://x\" in t.conf:1");
    assert!(build_text("http { server { location / { proxy_pass http://no-such-host.invalid; } } }").unwrap_err().starts_with("host not found in upstream \"no-such-host.invalid\" in t.conf:1"));
    assert_eq!(build_text("http { server { location ~ x { proxy_pass http://127.0.0.1:8081/u; } } }").unwrap_err(), "\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block in t.conf:1");
    let c = build_text("http { upstream grp { server 127.0.0.1:8081; } server { listen 127.0.0.1:8080; location /a/ { proxy_pass http://grp/b/; proxy_redirect default; } location /g { grpc_pass grpc://127.0.0.1:8082; } location /f { fastcgi_pass 127.0.0.1:9000; } location /m { memcached_pass 127.0.0.1:11211; } } }").unwrap();
    let locations = &c.servers[0].locations;
    assert!(locations.iter().any(|l| l.level.proxy.as_ref().is_some_and(|p| p.host == "grp" && p.uri.as_deref() == Some("/b/")) && l.level.proxy_redirect.as_ref().is_some_and(|r| r.len() == 1)));
    assert!(locations.iter().any(|l| l.level.grpc && l.level.proxy.is_some()));
    assert!(locations.iter().any(|l| l.level.fastcgi.is_some()));
    assert!(locations.iter().any(|l| l.level.memcached.is_some()));
}

#[test]
fn plain_inner_pass_ids_line_up_with_if_and_limit_except_levels() {
    let text = "events { } http { server { listen 127.0.0.1:8080; location /a { proxy_pass http://127.0.0.1:9001; if ($arg_x) { proxy_pass http://127.0.0.1:9002; } if ($arg_y) { return 204; } limit_except GET { proxy_pass http://127.0.0.1:9003; } } location /b { if ($arg_z) { grpc_pass 127.0.0.1:9004; } } location /c { proxy_pass http://127.0.0.1:9005; } } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let mut c = build_text(text).unwrap();
    let plain = plain::plain_servers(&main);
    let mut targets = HashMap::new();
    let mut stack: Vec<&Directive> = main.iter().collect();
    while let Some(d) = stack.pop() {
        if d.name.ends_with("_pass") { targets.insert(std::ptr::from_ref(d) as usize, d.args[0].rsplit('/').next().unwrap().to_string()); }
        stack.extend(d.block.iter().flatten());
    }
    assert_eq!(plain[0].inner.len(), c.servers[0].locations.len());
    let a = &plain[0].inner[0];
    assert_eq!((a.own[0].is_some(), a.ifs.len(), a.ifs[0][0].is_some(), a.ifs[1][0].is_none(), a.limit_except.is_some_and(|l| l[0].is_some())), (true, 2, true, true, true));
    assert_eq!(plain[0].inner[1].ifs.len(), 1);
    assert_eq!(plain[0].inner[2], plain::Inner { own: [plain[0].inner[2].own[0], None, None], ..Default::default() });
    let mut seen = Vec::new();
    for (l, i) in c.servers[0].locations.iter_mut().zip(&plain[0].inner) {
        let location = format!("{:?}", l.level.proxy);
        let pairs = plain::inner_levels(&mut l.level, i);
        assert_eq!(pairs.len(), i.ifs.len() + usize::from(i.limit_except.is_some()));
        for (id, level) in pairs {
            let runtime = format!("{:?}", level.proxy);
            match id[0] {
                Some(id) => { assert!(runtime.contains(&targets[&id]), "{runtime}"); seen.push(targets[&id].clone()); }
                None => assert_eq!(runtime, location),
            }
        }
    }
    assert_eq!(seen, ["127.0.0.1:9002", "127.0.0.1:9003", "127.0.0.1:9004"]);
}

#[test]
fn installed_passes_follow_locations_ifs_and_limit_except() {
    let text = "events { } http { server { listen 127.0.0.1:8080; \
        location /a { proxy_pass http://127.0.0.1:9001/a/; memcached_pass 127.0.0.1:11211; if ($arg_x) { proxy_pass http://127.0.0.1:9002; } if ($arg_y) { fastcgi_pass 127.0.0.1:9000; } limit_except GET { } \
            location /a/n { } location /a/m { grpc_pass 127.0.0.1:9003; } } \
        location /b { proxy_pass http://127.0.0.1:9001/b/; limit_except GET { proxy_pass https://127.0.0.1:9004; } } location /c { } } }";
    let c = build_text(text).unwrap();
    let l = &c.servers[0].locations;
    let (a, n, m, b, last) = (&l[0].level, &l[1].level, &l[2].level, &l[3].level, &l[4].level);
    let (pa, pb) = (a.proxy.clone().unwrap(), b.proxy.clone().unwrap());
    assert_eq!((pa.host.as_str(), pa.uri.as_deref(), pb.uri.as_deref(), pb.ssl), ("127.0.0.1:9001", Some("/a/"), Some("/b/"), false));
    assert!(Arc::ptr_eq(&pa.upstream, &pb.upstream));
    assert!(a.memcached.is_some() && a.fastcgi.is_none());
    assert_eq!(a.pass_facts.as_ref().map(|f| (f.host.clone(), f.uri.clone(), f.ssl, f.variable)), Some(("127.0.0.1:9001".into(), Some("/a/".into()), false, false)));
    let ifs: Vec<&Level> = a.script.iter().filter_map(|op| if let Op::If(_, _, l, _) = op { Some(&**l) } else { None }).collect();
    assert_eq!(ifs.len(), 2);
    assert_eq!(ifs[0].proxy.as_ref().map(|p| (p.host.as_str(), p.uri.clone())), Some(("127.0.0.1:9002", None)));
    assert!(Arc::ptr_eq(ifs[0].memcached.as_ref().unwrap(), a.memcached.as_ref().unwrap()));
    assert!(Arc::ptr_eq(ifs[1].proxy.as_ref().unwrap(), &pa) && ifs[1].fastcgi.is_some());
    assert!(Arc::ptr_eq(a.limit_except.as_ref().unwrap().1.proxy.as_ref().unwrap(), &pa));
    assert!(Arc::ptr_eq(a.limit_except.as_ref().unwrap().1.memcached.as_ref().unwrap(), a.memcached.as_ref().unwrap()));
    let own = b.limit_except.as_ref().unwrap().1.proxy.clone().unwrap();
    assert!(own.ssl && own.host == "127.0.0.1:9004" && !Arc::ptr_eq(&own, &pb));
    assert!(n.proxy.is_none() && n.memcached.is_none() && n.pass_facts.is_none());
    assert!(m.grpc && m.proxy.as_ref().is_some_and(|p| p.host == "127.0.0.1:9003") && m.memcached.is_none());
    assert!(last.proxy.is_none() && c.servers[0].level.proxy.is_none());
    assert_eq!(format!("{:?}", ifs[1].proxy), format!("{:?}", a.proxy));
}

#[test]
fn built_passes_share_named_and_implicit_groups() {
    let c = build_text("events { } http { upstream grp { server 127.0.0.1:8081; } server { listen 127.0.0.1:8080; \
        location /a { proxy_pass http://GRP/a/; } location /b { proxy_pass http://grp; } location /c { proxy_pass http://127.0.0.1:9001; } location /d { grpc_pass 127.0.0.1:9001; } location /e { proxy_pass http://$host; } } }").unwrap();
    let p: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy.clone().unwrap()).collect();
    assert!(Arc::ptr_eq(&p[0].upstream, &c.upstreams[0]) && Arc::ptr_eq(&p[1].upstream, &c.upstreams[0]) && !Arc::ptr_eq(&p[0], &p[1]));
    assert!(Arc::ptr_eq(&p[2].upstream, &p[3].upstream) && !Arc::ptr_eq(&p[2], &p[3]));
    assert!(p[4].url.is_some() && Arc::ptr_eq(&p[4].groups["grp"], &c.upstreams[0]) && p[4].implicit.lock().unwrap().contains_key("127.0.0.1:9001"));
    let implicit = p[4].implicit.lock().unwrap();
    assert!(implicit.len() == 1 && Arc::ptr_eq(&implicit["127.0.0.1:9001"], &p[2].upstream));
    assert_eq!((p[2].upstream.name.as_str(), p[2].upstream.peers.iter().map(|p| p.addr.to_string()).collect::<Vec<_>>()), ("127.0.0.1", vec!["127.0.0.1:9001".to_string()]));
}
