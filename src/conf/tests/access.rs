use super::*;

#[test]
fn limit_rate_values() {
    let c = build_text("http { limit_rate 12k; server { limit_rate_after $arg_a; } }").unwrap();
    let level = &c.servers[0].level;
    assert_eq!((level.limit_rate.0.len(), level.limit_rate_after.0.len()), (1, 1));
    assert_eq!(build_text("http { limit_rate 1x; }").unwrap_err(), "\"1x\" is invalid in t.conf:1");
    let c = build_text("http { proxy_method POST; server { location / { } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.proxy_method.as_ref().map(|m| m.0.len()), Some(1));
    let c = build_text("http { proxy_set_body \"a $arg_b\"; server { location / { } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.proxy_set_body.as_ref().map(|b| b.0.len()), Some(2));
    let c = build_text("http { proxy_limit_rate $upstream_http_x_rate; server { proxy_limit_rate 8k; } }").unwrap();
    assert_eq!(c.servers[0].level.proxy_limit_rate.0.len(), 1);
    assert_eq!(build_text("http { proxy_limit_rate 1x; }").unwrap_err(), "\"1x\" is invalid in t.conf:1");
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
fn limit_zones_declared_again_on_reload() {
    let conf = |rate: &str, size: &str| format!("http {{ limit_req_zone $uri zone=reload_req:{size} rate={rate}; limit_conn_zone $uri zone=reload_conn:{size}; server {{ location / {{ limit_req zone=reload_req; limit_conn reload_conn 1; }} }} }}");
    let first = build_text(&conf("1r/s", "1m")).unwrap();
    let second = build_text(&conf("5r/s", "2m")).unwrap();
    let level = |c: &Config| c.servers[0].locations[0].level.clone();
    let (a, b) = (level(&first), level(&second));
    assert!(format!("{:?}", a.limit_req[0]).contains("rate: 1000,"));
    assert!(format!("{:?}", b.limit_req[0]).contains("rate: 5000,"));
    assert_ne!(format!("{:?}", a.limit_conn[0]), format!("{:?}", b.limit_conn[0]));
    assert_eq!(build_text("http { limit_req_zone $uri zone=reload_req:1m; server { location / { limit_req zone=other; } } }").unwrap_err(), "zero size shared memory zone \"other\" in t.conf:1");
}
