use super::*;

#[test]
fn limit_rate_values() {
    let c = build_text("http { limit_rate 12k; server { limit_rate_after $arg_a; } }").unwrap();
    let level = &c.servers[0].level;
    assert_eq!((level.limit_rate.0.len(), level.limit_rate_after.0.len()), (1, 1));
    assert_eq!(build_text("http { limit_rate 1x; }").unwrap_err(), "\"limit_rate\" directive invalid value in t.conf:1");
    let c = build_text("http { proxy_method POST; server { location / { } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.proxy_method.as_ref().map(|m| m.0.len()), Some(1));
    let c = build_text("http { proxy_set_body \"a $arg_b\"; server { location / { } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.proxy_set_body.as_ref().map(|b| b.0.len()), Some(2));
    let c = build_text("http { proxy_limit_rate $upstream_http_x_rate; server { proxy_limit_rate 8k; } }").unwrap();
    assert_eq!(c.servers[0].level.proxy_limit_rate.0.len(), 1);
    assert_eq!(build_text("http { proxy_limit_rate 1x; }").unwrap_err(), "\"proxy_limit_rate\" directive invalid value in t.conf:1");
    let c = build_text("http { proxy_pass_request_body off; server { proxy_pass_request_headers off; } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_pass_request_headers, c.servers[0].level.proxy_pass_request_body), (false, false));
    let c = build_text("http { proxy_next_upstream http_404; server { proxy_next_upstream error off; } server { } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_next_upstream.len(), c.servers[1].level.proxy_next_upstream.as_slice()), (0, &["http_404".to_string()][..]));
    let c = build_text("http { proxy_next_upstream_tries 2; proxy_next_upstream_timeout 3800ms; server { proxy_next_upstream_timeout 2s; } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_next_upstream_tries, c.servers[0].level.proxy_next_upstream_timeout), (2, Duration::from_secs(2)));
    assert_eq!(millis("3800ms"), Ok(Duration::from_millis(3800)));
    let c = build_text("http { proxy_read_timeout 500ms; server { } server { proxy_read_timeout 2; } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_read_timeout, c.servers[1].level.proxy_read_timeout), (Duration::from_millis(500), Duration::from_secs(2)));
    assert!(build_text("http { proxy_read_timeout 5x; }").is_err());
    let c = build_text("http { proxy_send_timeout 100ms; server { } server { proxy_send_timeout \"1m 30s\"; } }").unwrap();
    assert_eq!((c.servers[0].level.proxy_send_timeout, c.servers[1].level.proxy_send_timeout), (Duration::from_millis(100), Duration::from_secs(90)));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.proxy_send_timeout, Duration::from_secs(60));
    assert!(build_text("http { proxy_send_timeout 1s1m; }").is_err());
    assert!(build_text("http { proxy_next_upstream_tries x; }").is_err());
    let c = build_text("http { grpc_next_upstream http_404 non_idempotent; grpc_next_upstream_tries 3; server { grpc_next_upstream off; grpc_next_upstream_timeout 2s; grpc_intercept_errors on; } server { } }").unwrap();
    let [off, on] = [0, 1].map(|i| &c.servers[i].level);
    assert_eq!((off.grpc_next_upstream.clone(), off.grpc_intercept_errors, on.grpc_next_upstream.0.len(), on.grpc_intercept_errors), ((Vec::new(), 3, Duration::from_secs(2)), true, 2, false));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.grpc_next_upstream.0, ["error", "timeout"]);
    assert!(build_text("http { grpc_next_upstream updating; }").is_err());
    let c = build_text("http { if_modified_since before; server { location / { if_modified_since off; } } }").unwrap();
    assert_eq!((c.servers[0].level.if_modified_since, c.servers[0].locations[0].level.if_modified_since), (Some(true), None));
    assert!(build_text("http { if_modified_since x; }").unwrap_err().starts_with("invalid value \"x\""));
    let c = build_text("http { autoindex on; charset koi8-r; server { autoindex_format xml; location / { autoindex off; charset off; } } }").unwrap();
    let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((server.autoindex, server.autoindex_format, server.charset.is_some()), (true, crate::autoindex::Format::Xml, true));
    assert_eq!((location.autoindex, location.autoindex_format, location.charset.is_some()), (false, crate::autoindex::Format::Xml, false));
    assert!(build_text("http { autoindex_format yaml; }").unwrap_err().starts_with("invalid value \"yaml\""));
}

#[test]
fn https_and_limit_except() {
    let c = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; location / { proxy_pass https://127.0.0.1/u; } \
                        location /l { limit_except GET { } } } }").unwrap();
    let s = &c.servers[0];
    assert_eq!(s.ssl, ["127.0.0.1:8443".parse().unwrap()]);
    let p = s.locations[0].level.proxy.as_ref().unwrap();
    assert!(p.ssl);
    assert_eq!(p.upstream.peers[0].addr.to_string(), "127.0.0.1:443");
    let redirect = s.locations[0].level.proxy_redirect.as_ref().unwrap();
    assert!(matches!(&redirect[0].pattern, CookiePattern::Text(t) if matches!(&t.0[..], [Part::Text(u)] if u == "https://127.0.0.1/u")));
    assert_eq!(s.locations[1].level.limit_except.as_ref().unwrap().0, ["GET", "HEAD"]);
    let c = build_text("http { server { break; location / { return 200; limit_except GET { } } } }").unwrap();
    let level = &c.servers[0].locations[0].level;
    assert_eq!(level.script.len(), 1);
    assert!(level.limit_except.as_ref().unwrap().1.script.is_empty());
}

#[test]
fn secure_link_secret_replaces_and_is_replaced_by_secure_link() {
    let c = build_text("http { server { listen 127.0.0.1:8080; secure_link $arg_h; secure_link_md5 s$uri; \
        location /a { } location /b { secure_link_secret s; location /b/c { } location /b/d { secure_link $arg_x; } } } }").unwrap();
    let link = |l: &Level| l.secure_link.as_ref().map(|s| (s.variable.is_some(), s.md5.is_some(), s.secret.is_some()));
    let a = &c.servers[0].locations[0].level;
    let b = c.servers[0].locations.iter().find(|l| l.level.secure_link.as_ref().is_some_and(|s| s.secret.is_some())).map(|l| &l.level).unwrap();
    assert_eq!(link(a), Some((true, true, false)));
    assert_eq!(link(b), Some((false, false, true)));
    let d = build_text("http { server { listen 127.0.0.1:8080; location /b { secure_link_secret s; location /b/d { secure_link $arg_x; } } } }").unwrap();
    let inner: Vec<_> = d.servers[0].locations.iter().map(|l| link(&l.level)).collect();
    assert!(inner.contains(&Some((true, false, false))));
    let e = build_text("http { secure_link $arg_h; secure_link_secret s; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; secure_link_secret t; } }").unwrap();
    assert_eq!([link(&e.servers[0].level), link(&e.servers[1].level)], [Some((true, false, false)), Some((false, false, true))]);
    assert!(build_text("http { server { listen 127.0.0.1:8080; location / { secure_link $arg_h; secure_link_secret s; } } }").unwrap_err().contains("cannot be mixed"));
}

#[test]
fn http_access_rules_take_unix_clients_as_nginx_does() {
    let c = build_text("http { server { listen 127.0.0.1:8080; location /au { allow unix:; } location /du { deny unix:; } location /da { deny all; } location /d6 { deny ::/0; } } }").unwrap();
    let level = |i: usize| &c.servers[0].locations[i].level;
    let (unix, lo, six) = (crate::unix::PEER.ip(), std::net::IpAddr::from([127, 0, 0, 1]), "::1".parse().unwrap());
    assert_eq!(level(0).access, [(Some(crate::geo::unix()), true)]);
    assert!(!crate::http::denied(level(0), unix) && !crate::http::denied(level(0), lo));
    assert!(crate::http::denied(level(1), unix) && !crate::http::denied(level(1), lo) && !crate::http::denied(level(1), six));
    assert!(crate::http::denied(level(2), unix) && crate::http::denied(level(2), lo));
    assert!(!crate::http::denied(level(3), unix) && crate::http::denied(level(3), six));
    assert_eq!(build_text("http { server { allow unix:/a; } }").unwrap_err(), "invalid parameter \"unix:/a\" in t.conf:1");
}

#[test]
fn auth_request_set_replaces_the_inherited_list() {
    let c = build_text("http { auth_request_set $a $uri; auth_request_set $b 1; server { location / { } location /s { auth_request_set $args x; } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| l.level.auth_request_set.len()).collect::<Vec<_>>(), [2, 1]);
    assert!(build_text("http { auth_request_set $uri 1; }").is_err());
    assert!(build_text("http { auth_request_set a 1; }").is_err());
}

#[test]
fn real_ip_settings() {
    let c = build_text("http { set_real_ip_from 10.0.0.0/8; set_real_ip_from ::1; server { listen 127.0.0.1:8080 proxy_protocol; location / { real_ip_header proxy_protocol; real_ip_recursive on; } } }").unwrap();
    let l = &c.servers[0].locations[0].level;
    assert_eq!((l.real_ip_from.len(), l.real_ip_header.as_str(), l.real_ip_recursive, c.servers[0].level.real_ip_header.as_str()), (2, "proxy_protocol", true, "X-Real-IP"));
    assert_eq!(c.servers[0].proxy_protocol, ["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);
    assert_eq!(build_text("http { set_real_ip_from no-such-host.invalid; }").unwrap_err(), "host not found in set_real_ip_from \"no-such-host.invalid\" in t.conf:1");
    assert_eq!(build_text("http { set_real_ip_from 1/8; }").unwrap_err(), "host not found in set_real_ip_from \"1/8\" in t.conf:1");
    for text in ["http { set_real_ip_from 1; server { } }", "http { server { set_real_ip_from 1; } }", "http { server { location / { set_real_ip_from 1; } } }"] {
        let c = build_text(text).unwrap();
        let s = &c.servers[0];
        assert_eq!(s.locations.first().map_or(&s.level, |l| &l.level).real_ip_from.len(), 1, "{text}");
    }
    assert_eq!(real_ip_from(&crate::host::Os, "1"), Ok(vec![crate::geo::net("0.0.0.1").unwrap()]));
}

#[test]
fn low_address_bits_are_meaningless_but_accepted() {
    let text = "http { geoip_proxy 10.0.0.1/8; geoip_proxy 10.0.0.0/8; geoip_proxy 255.255.255.255;\nset_real_ip_from 192.168.1.1/24; set_real_ip_from 10.0.0.0/8;\n\
        server { listen 127.0.0.1:8080; allow 10.1.2.3/16; deny 2001:db8::1/32; allow 127.0.0.1; deny all;\nlocation / { allow unix:; deny ::/0; } } }\n\
        mail { auth_http 127.0.0.1:80; set_real_ip_from 10.0.0.1/8;\nserver { listen 127.0.0.1:8025; protocol smtp; set_real_ip_from ::1/64; set_real_ip_from ::1; } }\n\
        stream { set_real_ip_from 10.0.0.1/8;\nserver { listen 127.0.0.1:9000; allow 192.168.1.1/24; deny 0.0.0.0/0; return x; } }";
    let warning = |arg: &str, line: u32| format!("low address bits of {arg} are meaningless in t.conf:{line}");
    assert_eq!(build_text(text).unwrap().warnings, [
        warning("10.0.0.1/8", 1), warning("192.168.1.1/24", 2), warning("10.1.2.3/16", 3), warning("2001:db8::1/32", 3),
        warning("10.0.0.1/8", 5), warning("::1/64", 6), warning("10.0.0.1/8", 7), warning("192.168.1.1/24", 8),
    ]);
    assert_eq!(crate::geo::low_bits("::ffff:10.0.0.1/104", "t:1"), Some(warning("::ffff:10.0.0.1/104", 1).replace("t.conf", "t")));
    assert_eq!([crate::geo::low_bits("10.0.0.1/32", "t:1"), crate::geo::low_bits("10.0.0.1", "t:1"), crate::geo::low_bits("10.0.0.1/33", "t:1"), crate::geo::low_bits("x/8", "t:1")], [None, None, None, None]);
}

#[test]
fn limit_req_zone_key_names_a_map_of_the_same_build() {
    fn built(i: usize) -> Result<usize, String> {
        let text = format!("http {{ limit_req_zone $map_key_{i} zone=map_key_{i}:1m rate=1r/s; map $uri $map_key_{i} {{ default k; }} server {{ location / {{ limit_req zone=map_key_{i}; }} }} }}");
        build_text(&text).map(|c| c.servers[0].locations[0].level.limit_req.len())
    }
    assert_eq!((built(0), built(0)), (Ok(1), Ok(1)));
    let threads: Vec<_> = (1..5).map(|i| std::thread::spawn(move || (built(i), built(i)))).collect();
    for t in threads { assert_eq!(t.join().unwrap(), (Ok(1), Ok(1))) }
}

#[test]
fn limit_req_settings_are_inherited() {
    let c = build_text("http { limit_req_zone $uri zone=conf_test:1m rate=1r/s; limit_req zone=conf_test; limit_req_log_level warn; limit_req_status 429; server { location / { } location /s { limit_req_dry_run on; limit_req_log_level info; } } }").unwrap();
    let at = |i: usize| &c.servers[0].locations[i].level;
    assert_eq!((at(0).limit_req.len(), at(0).limit_req_log_level, at(0).limit_req_status, at(0).limit_req_dry_run), (1, 3, 429, false));
    assert_eq!((at(1).limit_req_log_level, at(1).limit_req_dry_run), (1, true));
    assert!(build_text("http { limit_req_status 600; }").is_err());
    assert!(build_text("http { limit_req_log_level debug; }").is_err());
    assert!(build_text("http { limit_req zone=missing; }").is_err());
    let c = build_text("http { limit_conn_zone $uri zone=conf_conn:1m; limit_conn conf_conn 2; limit_conn_status 429; server { location / { limit_conn_log_level notice; limit_conn_dry_run on; } } }").unwrap();
    let l = &c.servers[0].locations[0].level;
    assert_eq!((l.limit_conn.len(), l.limit_conn_status, l.limit_conn_log_level, l.limit_conn_dry_run), (1, 429, 2, true));
    assert!(build_text("http { limit_conn missing 1; }").is_err());
}

#[test]
fn auth_delay() {
    let c = build_text("http { auth_delay 2s; server { listen 127.0.0.1:8080; location / { } location /s { auth_delay 300ms; } } }").unwrap();
    assert_eq!(c.servers[0].locations.iter().map(|l| l.level.auth_delay).collect::<Vec<_>>(), [Duration::from_secs(2), Duration::from_millis(300)]);
    assert_eq!(build_text("http { server { listen 127.0.0.1:8080; } }").unwrap().servers[0].level.auth_delay, Duration::ZERO);
    assert!(build_text("http { auth_delay x; }").is_err());
}

#[test]
fn limit_req_and_limit_conn_are_built_from_their_plain_values() {
    let strings = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let block = parse("limit_req_zone k zone=a:1m rate=1r/s; limit_req_zone k zone=b:1m rate=2r/s; limit_conn_zone k zone=c:1m; limit_conn_zone k zone=d:1m;", Path::new("t.conf")).unwrap();
    let names = crate::vars::Names::default();
    let req_zones = crate::limit::declare_plain(&block, &names, 0, &mut |_: crate::limit::ZoneLoad| {}).unwrap();
    let conn_zones = crate::limit::declare_conn_plain(&block, &names, 0, &mut |_: crate::limit::ZoneLoad| {}).unwrap();
    let req = Builder::plain_limit_req(&[strings(&["zone=a", "burst=5", "nodelay"]), strings(&["zone=b", "delay=2"])], &req_zones).unwrap();
    let conn = Builder::plain_limit_conn(&[strings(&["c", "3"]), strings(&["d", "4"])], &conn_zones).unwrap();
    let (reqs, conns) = crate::conf::plain_build::build_limits((std::collections::HashMap::from([(7, req)]), std::collections::HashMap::from([(7, conn)])), &crate::limit::Zones { req: crate::limit::build_zones(req_zones), conn: crate::limit::build_conn_zones(conn_zones), ..Default::default() });
    assert_eq!(reqs[&7].iter().map(|l| l.zone().name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    let req_text = format!("{:?}", reqs[&7]);
    assert!(req_text.contains("rate: 1000, ") && req_text.contains("}, burst: 5000, delay: 18446744073709551615 }") && req_text.contains("rate: 2000, ") && req_text.contains("}, burst: 0, delay: 2000 }"), "{req_text}");
    assert_eq!(conns[&7].iter().map(|l| l.zone().name.as_str()).collect::<Vec<_>>(), ["c", "d"]);
    let conn_text = format!("{:?}", conns[&7]);
    assert!(conn_text.contains("}, max: 3 }") && conn_text.contains("}, max: 4 }"), "{conn_text}");
    let c = build_text("http { limit_req_zone $uri zone=plain_req_a:1m rate=1r/s; limit_req_zone $uri zone=plain_req_b:1m rate=2r/s; limit_conn_zone $uri zone=plain_conn_a:1m; limit_conn_zone $uri zone=plain_conn_b:1m; limit_req zone=plain_req_a burst=5 nodelay; limit_req zone=plain_req_b delay=2; limit_conn plain_conn_a 3; limit_conn plain_conn_b 4; server { listen 127.0.0.1:8080; } }").unwrap();
    assert_eq!((c.servers[0].level.limit_req.len(), c.servers[0].level.limit_conn.len()), (2, 2));
    assert!(build_text("http { limit_req_zone $uri zone=plain_req_c:1m rate=1r/s; limit_req zone=plain_req_c; limit_req zone=plain_req_c burst=2; }").unwrap_err().contains("\"limit_req\" directive is duplicate in t.conf:1"));
    assert!(build_text("http { limit_req zone=plain_req_missing; }").unwrap_err().contains("zero size shared memory zone \"plain_req_missing\" in t.conf:1"));
    assert!(build_text("http { limit_conn_zone $uri zone=plain_conn_c:1m; limit_conn plain_conn_c 1; limit_conn plain_conn_c 2; }").unwrap_err().contains("\"limit_conn\" directive is duplicate in t.conf:1"));
    assert!(build_text("http { limit_conn plain_conn_missing 1; }").unwrap_err().contains("zero size shared memory zone \"plain_conn_missing\" in t.conf:1"));
}

#[test]
fn installed_limits_follow_http_server_locations_ifs_and_limit_except() {
    let text = "http { limit_req_zone $uri zone=inst_req_a:1m rate=1r/s; limit_req_zone $uri zone=inst_req_b:1m rate=2r/s; limit_conn_zone $uri zone=inst_conn_a:1m; limit_conn_zone $uri zone=inst_conn_b:1m; \
        limit_req zone=inst_req_a; limit_conn inst_conn_a 1; \
        server { listen 127.0.0.1:8080; limit_conn inst_conn_b 2; limit_conn inst_conn_a 3; \
            location /a { if ($arg_x) { } limit_except GET { } location /a/n { } location /a/m { limit_req zone=inst_req_b burst=3; limit_req zone=inst_req_a; } } \
            location /b { limit_req zone=inst_req_b; } } server { listen 127.0.0.1:8081; } }";
    let c = build_text(text).unwrap();
    let s = &c.servers[0];
    let l = &s.locations;
    let dbg = |v: &dyn std::fmt::Debug| format!("{v:?}");
    let (a, n, m, b) = (&l[0].level, &l[1].level, &l[2].level, &l[3].level);
    assert_eq!((s.level.limit_req.len(), s.level.limit_conn.len()), (1, 2));
    assert_eq!((c.servers[1].level.limit_req.len(), c.servers[1].level.limit_conn.len()), (1, 1));
    assert_eq!(dbg(&c.servers[1].level.limit_req), dbg(&s.level.limit_req));
    for level in [a, n, b] { assert_eq!(dbg(&level.limit_conn), dbg(&s.level.limit_conn)) }
    for level in [a, n] { assert_eq!(dbg(&level.limit_req), dbg(&s.level.limit_req)) }
    assert_eq!((m.limit_req.len(), b.limit_req.len()), (2, 1));
    let ifs: Vec<&Level> = a.script.iter().filter_map(|op| if let Op::If(_, _, l, _) = op { Some(&**l) } else { None }).collect();
    assert_eq!(ifs.len(), 1);
    let except = &a.limit_except.as_ref().unwrap().1;
    for level in [ifs[0], &**except] { assert_eq!((dbg(&level.limit_req), dbg(&level.limit_conn)), (dbg(&a.limit_req), dbg(&a.limit_conn))) }
    assert!(build_text("http { server { location / { if ($arg_x) { limit_req zone=x; } } } }").unwrap_err().contains("\"limit_req\" directive is not allowed here"));
}

#[test]
fn limit_req_and_limit_conn_read_plain_values() {
    let strings = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let block = parse("limit_req_zone k zone=a:1m rate=1r/s; limit_conn_zone k zone=c:1m;", Path::new("t.conf")).unwrap();
    let names = crate::vars::Names::default();
    let req_zones = crate::limit::declare_plain(&block, &names, 0, &mut |_: crate::limit::ZoneLoad| {}).unwrap();
    let conn_zones = crate::limit::declare_conn_plain(&block, &names, 0, &mut |_: crate::limit::ZoneLoad| {}).unwrap();
    assert_eq!((req_zones[0].name.as_str(), conn_zones[0].name.as_str()), ("a", "c"));
    let req = Builder::plain_limit_req(&[strings(&["zone=a", "burst=5", "nodelay"])], &req_zones).unwrap();
    assert_eq!(req, [crate::limit::ReqPlain { zone: "a".into(), burst: 5000, delay: u64::MAX }]);
    let conn = Builder::plain_limit_conn(&[strings(&["c", "3"])], &conn_zones).unwrap();
    assert_eq!(conn, [crate::limit::ConnPlain { zone: "c".into(), max: 3 }]);
    assert_eq!(Builder::plain_limit_req(&[strings(&["zone=a"]), strings(&["zone=a", "burst=2"])], &req_zones).unwrap_err(), "\"limit_req\" directive is duplicate");
    assert_eq!(Builder::plain_limit_req(&[strings(&["zone=b"])], &req_zones).unwrap_err(), "zero size shared memory zone \"b\"");
    assert_eq!(Builder::plain_limit_conn(&[strings(&["c", "1"]), strings(&["c", "2"])], &conn_zones).unwrap_err(), "\"limit_conn\" directive is duplicate");
    assert_eq!(Builder::plain_limit_conn(&[strings(&["d", "1"])], &conn_zones).unwrap_err(), "zero size shared memory zone \"d\"");
}

#[test]
fn every_level_shares_one_limit_zone_arc() {
    let c = build_text("http { limit_req_zone $uri zone=share_req:1m rate=1r/s; limit_conn_zone $uri zone=share_conn:1m; limit_req zone=share_req; limit_conn share_conn 1; \
        server { listen 127.0.0.1:8080; location /a { limit_req zone=share_req burst=2; limit_conn share_conn 2; } location /b { } } server { listen 127.0.0.1:8081; limit_req zone=share_req burst=3; } }").unwrap();
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let (a, b) = (&s.locations[0].level, &s.locations[1].level);
    let req = s.level.limit_req[0].zone();
    for level in [a, b, &t.level] { assert!(Arc::ptr_eq(level.limit_req[0].zone(), req)) }
    let conn = s.level.limit_conn[0].zone();
    for level in [a, b, &t.level] { assert!(Arc::ptr_eq(level.limit_conn[0].zone(), conn)) }
}
