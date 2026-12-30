use super::*;

#[test]
fn memcached_options_are_inherited() {
    let c = build_text("http { memcached_bind 127.0.0.2; memcached_buffer_size 1k; memcached_connect_timeout 1s; memcached_send_timeout 2s; memcached_read_timeout 3s; memcached_next_upstream_tries 2; memcached_next_upstream_timeout 500ms; memcached_socket_keepalive on; server { location / { memcached_bind off; } location /v { memcached_bind $arg_a transparent; } } }").unwrap();
    let (off, var) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!((c.servers[0].level.memcached_bind.is_some(), off.memcached_bind.is_some(), var.memcached_bind.as_ref().map(|b| b.1)), (true, false, Some(true)));
    assert_eq!((off.memcached_buffer_size, off.memcached_timeouts.map(|t| t.as_millis()), off.memcached_next_upstream_tries, off.memcached_next_upstream_timeout.as_millis(), off.memcached_socket_keepalive), (1024, [1000, 2000, 3000], 2, 500, true));
    let d = build_text("http { server { } }").unwrap();
    let l = &d.servers[0].level;
    assert_eq!((l.memcached_buffer_size, l.memcached_timeouts, l.memcached_next_upstream_tries, l.memcached_socket_keepalive), (4096, [Duration::from_secs(60); 3], 0, false));
    assert_eq!(build_text("http { memcached_buffer_size x; }").unwrap_err(), "\"memcached_buffer_size\" directive invalid value in t.conf:1");
    assert_eq!(build_text("http { memcached_next_upstream_tries x; }").unwrap_err(), "\"memcached_next_upstream_tries\" directive invalid number in t.conf:1");
}

#[test]
fn grpc_pass_takes_grpc_urls_and_its_own_headers() {
    let c = build_text("http { grpc_set_header X a; proxy_set_header Y b; server { location /a { grpc_pass grpc://127.0.0.1:1; location /a/b { } } \
        location /s { grpc_pass grpcs://127.0.0.1:2; grpc_set_header Z c; grpc_buffer_size 8k; grpc_read_timeout 5s; } location /p { grpc_pass 127.0.0.1:3; proxy_pass http://127.0.0.1:4; } } }").unwrap();
    let l = &c.servers[0].locations;
    let (a, nested, s, p) = (&l[0].level, &l[l[0].children[0]].level, &l[2].level, &l[3].level);
    assert!(a.grpc && !a.proxy.as_ref().unwrap().ssl && a.grpc_set_header[0].0 == "X");
    assert!(!nested.grpc && nested.proxy.is_none());
    assert!(s.grpc && s.proxy.as_ref().unwrap().ssl && s.grpc_set_header.len() == 1 && s.grpc_set_header[0].0 == "Z");
    assert_eq!((s.grpc_buffer_size, s.grpc_timeouts[1], a.grpc_buffer_size), (8 << 10, Duration::from_secs(5), 4 << 10));
    assert!(!p.grpc && p.proxy.is_some());
    assert!(build_text("http { server { location / { grpc_pass grpc://127.0.0.1:1/x; } } }").is_err());
    assert!(build_text("http { server { grpc_pass 127.0.0.1:1; } }").is_err());
    let c = build_text("http { server { location / { grpc_pass $arg_b; } } }").unwrap();
    let p = c.servers[0].locations[0].level.proxy.clone().unwrap();
    assert!(p.grpc && p.url.as_ref().unwrap().0.len() == 1);
}

#[test]
fn memcached_directives() {
    let c = build_text("http { memcached_gzip_flag 2; server { listen 127.0.0.1:8080; location / { set $memcached_key $uri; memcached_pass 127.0.0.1:11211; memcached_next_upstream not_found error; } location /a { } } }").unwrap();
    let (l, a) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert!(l.memcached.is_some() && a.memcached.is_none());
    assert_eq!((l.memcached_gzip_flag, l.memcached_next_upstream.clone()), (2, vec!["not_found".to_string(), "error".to_string()]));
    assert_eq!(a.memcached_next_upstream, ["error", "timeout"]);
    let e = build_text("http { server { location / { memcached_next_upstream http_404; } } }").unwrap_err();
    assert!(e.contains("invalid value \"http_404\""), "{e}");
    let e = build_text("http { memcached_gzip_flag x; }").unwrap_err();
    assert!(e.contains("\"memcached_gzip_flag\" directive invalid number"), "{e}");
}

#[test]
fn uwsgi_buffers_keep_to_each_other_as_nginx_checks_them() {
    let pass = |set: &str| build_text(&format!("http {{ server {{ location / {{ uwsgi_pass 127.0.0.1:1; {set} }} }} }}"));
    assert_eq!(pass("uwsgi_buffers 1 4k;").unwrap_err(), "there must be at least 2 \"uwsgi_buffers\" in t.conf:1");
    assert!(pass("uwsgi_buffers 2 4k; uwsgi_busy_buffers_size 4k;").is_ok());
    assert!(pass("uwsgi_buffer_size 16k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be less than"));
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 2k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be equal to or greater"));
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 16k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be less than"));
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 12k;").is_ok());
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_temp_file_write_size 2k;").unwrap_err().contains("\"uwsgi_temp_file_write_size\" must be equal to or greater"));
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 2k;").unwrap_err().contains("\"uwsgi_max_temp_file_size\" must be equal to zero"));
    assert!(pass("uwsgi_limit_rate x;").unwrap_err().contains("\"uwsgi_limit_rate\" directive invalid value"));
    assert!(pass("uwsgi_buffering x;").is_err() && pass("uwsgi_request_buffering x;").is_err());
    assert!(pass("uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 4k; uwsgi_temp_file_write_size 4k;").is_ok());
}

#[test]
fn scgi_buffers_keep_to_each_other_as_nginx_checks_them() {
    let pass = |set: &str| build_text(&format!("http {{ server {{ location / {{ scgi_pass 127.0.0.1:1; {set} }} }} }}"));
    assert_eq!(pass("scgi_buffers 1 4k;").unwrap_err(), "there must be at least 2 \"scgi_buffers\" in t.conf:1");
    assert!(pass("scgi_buffers 2 4k; scgi_busy_buffers_size 4k;").is_ok());
    assert!(pass("scgi_buffer_size 16k;").unwrap_err().contains("\"scgi_busy_buffers_size\" must be less than"));
    assert!(pass("scgi_buffers 4 4k; scgi_temp_file_write_size 2k;").unwrap_err().contains("\"scgi_temp_file_write_size\" must be equal to or greater"));
    assert!(pass("scgi_buffers 4 4k; scgi_max_temp_file_size 2k;").unwrap_err().contains("\"scgi_max_temp_file_size\" must be equal to zero"));
    assert!(pass("scgi_limit_rate x;").unwrap_err().contains("\"scgi_limit_rate\" directive invalid value"));
    assert!(pass("proxy_buffers 1 4k;").is_err() && pass("scgi_buffers 4 4k; scgi_max_temp_file_size 4k;").is_ok());
}

#[test]
fn grpc_header_and_connection_directives_are_kept_apart_from_proxy() {
    let c = build_text("http { grpc_hide_header X-A; grpc_ignore_headers X-Accel-Redirect; proxy_bind 127.0.0.3; server { listen 127.0.0.1:8080; \
        location /a { grpc_hide_header X-B; grpc_pass_header X-Accel-Buffering; grpc_bind 127.0.0.2 transparent; grpc_socket_keepalive on; } location /b { } } }").unwrap();
    let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
    assert_eq!((a.grpc_hide_header.clone(), a.grpc_pass_header.clone(), b.grpc_hide_header.clone()), (vec!["x-b".to_string()], vec!["x-accel-buffering".to_string()], vec!["x-a".to_string()]));
    assert!(a.proxy_hide_header.is_empty() && a.proxy_ignore_headers.is_empty() && a.grpc_ignore_headers == ["x-accel-redirect"]);
    assert!(a.grpc_bind.as_ref().is_some_and(|b| b.1) && b.grpc_bind.is_none() && a.grpc_socket_keepalive && !b.grpc_socket_keepalive && !a.proxy_socket_keepalive);
    assert!(build_text("http { grpc_ignore_headers Server; }").is_err());
}

#[test]
fn fastcgi_header_and_store_directives_are_kept_apart_from_proxy() {
    let c = build_text("http { fastcgi_hide_header X-A; fastcgi_ignore_headers X-Accel-Redirect; fastcgi_store_access user:rw all:r; server { listen 127.0.0.1:8080; \
        location /a { fastcgi_hide_header X-B; fastcgi_pass_header X-Accel-Buffering; fastcgi_pass_request_headers off; fastcgi_store on; } location /b { fastcgi_store /s$uri; } } }").unwrap();
    let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
    assert_eq!((a.fastcgi_hide_header.clone(), a.fastcgi_pass_header.clone(), b.fastcgi_hide_header.clone()), (vec!["x-b".to_string()], vec!["x-accel-buffering".to_string()], vec!["x-a".to_string()]));
    assert!(a.proxy_hide_header.is_empty() && a.proxy_ignore_headers.is_empty() && a.proxy_store.is_none());
    assert_eq!((a.fastcgi_ignore_headers.clone(), a.fastcgi_pass_request_headers, b.fastcgi_pass_request_headers), (vec!["x-accel-redirect".to_string()], false, true));
    assert!(matches!(a.fastcgi_store, Some(None)) && matches!(b.fastcgi_store, Some(Some(_))) && a.fastcgi_store_access == 0o604);
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_store_access, 0o600);
    assert!(build_text("http { fastcgi_ignore_headers Server; }").is_err());
}

#[test]
fn a_param_that_only_hides_a_header_is_left_out_when_empty() {
    for kind in ["fastcgi", "scgi", "uwsgi"] {
        let c = build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {kind}_param HTTP_A ''; {kind}_param HTTP_B $arg_b; {kind}_param HTTP_ ''; {kind}_param C ''; {kind}_param HTTP_D d; {kind}_param E '' if_not_empty; location / {{ {kind}_pass 127.0.0.1:8081; }} }} }}")).unwrap();
        let level = &c.servers[0].locations[0].level;
        let set = match kind { "fastcgi" => &level.fastcgi_param, "scgi" => &level.scgi_param, _ => &level.uwsgi_param };
        assert_eq!(set.iter().map(|p| (p.0.as_str(), p.2)).collect::<Vec<_>>(), [("HTTP_A", true), ("HTTP_B", false), ("HTTP_", false), ("C", false), ("HTTP_D", false), ("E", true)], "{kind}");
    }
}

#[test]
fn scgi_pass_and_its_params() {
    let c = build_text("http { server { listen 127.0.0.1:8080; scgi_param A $uri; scgi_param A2 b; \
        location /a { scgi_pass 127.0.0.1:8081; scgi_pass_request_headers off; } location /b { scgi_pass $arg_b; scgi_param B 1 if_not_empty; } location /c { scgi_pass 127.0.0.1:8081; proxy_pass http://127.0.0.1:8082; } } }").unwrap();
    let [a, b, c] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
    assert!(a.scgi && a.proxy.is_some() && !a.scgi_pass_request_headers && a.scgi_param.len() == 2 && a.scgi_pass_request_body);
    assert!(b.scgi && b.proxy.as_ref().unwrap().url.is_some() && b.scgi_param.len() == 1 && b.scgi_param[0].2);
    assert!(!c.scgi);
    assert!(build_text("http { server { listen 127.0.0.1:8080; location / { scgi_pass 127.0.0.1:8081/x; } } }").unwrap_err().contains("invalid host in upstream"));
    assert!(build_text("http { server { listen 127.0.0.1:8080; scgi_param A b if_empty; } }").unwrap_err().contains("invalid parameter \"if_empty\""));
}

#[test]
fn uwsgi_pass_takes_uwsgi_and_suwsgi_addresses() {
    let c = build_text("http { server { listen 127.0.0.1:8080; uwsgi_param A $uri; uwsgi_modifier1 5; \
        location /a { uwsgi_pass suwsgi://127.0.0.1:8081; uwsgi_pass_request_headers off; } location /b { uwsgi_pass 127.0.0.1:8081; uwsgi_param B 1 if_not_empty; } location /c { uwsgi_pass uwsgi://127.0.0.1:8081; proxy_pass http://127.0.0.1:8082; } } }").unwrap();
    let [a, b, p] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
    assert!(a.uwsgi && a.proxy.as_ref().unwrap().ssl && !a.uwsgi_pass_request_headers && a.uwsgi_param.len() == 1 && a.uwsgi_modifier == [5, 0]);
    assert!(b.uwsgi && !b.proxy.as_ref().unwrap().ssl && b.uwsgi_pass_request_headers && b.uwsgi_param.len() == 1 && b.uwsgi_param[0].2);
    assert!(!p.uwsgi && !p.grpc);
    assert!(build_text("http { server { listen 127.0.0.1:8080; location / { uwsgi_pass uwsgi://127.0.0.1:8081/x; } } }").unwrap_err().contains("invalid host in upstream"));
    assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_param A b if_empty; } }").unwrap_err().contains("invalid parameter \"if_empty\""));
    assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_modifier1 x; } }").is_err());
}

#[test]
fn runtime_backend_fields_keep_their_types() {
    let level = Level::default();
    let _: (&Option<Arc<Proxy>>, &Option<Arc<Proxy>>) = (&level.fastcgi, &level.memcached);
    assert!(size_of::<LevelOf<kind::Plain>>() <= size_of::<Level>());
}
