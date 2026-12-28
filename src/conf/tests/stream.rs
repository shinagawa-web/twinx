use super::*;

#[test]
fn stream_ssl_certificate_with_variables_is_kept_as_pieces_to_load_per_connection() {
    let c = build_text("stream { ssl_session_tickets off; server { listen 9000 ssl; return $ssl_protocol; ssl_certificate $ssl_server_name.crt; ssl_certificate_key k.key; } }").unwrap();
    let (files, prefix) = c.stream[0].cert_vars.clone().unwrap();
    use crate::stream_proxy::Piece::{Text, Var};
    assert_eq!(files, [(vec![Var("ssl_server_name".into()), Text(".crt".into())], vec![Text(prefix.join("k.key").to_string_lossy().into_owned())])]);
    assert!(!c.stream[0].sessions.tickets && c.stream[0].tls.is_some());
    assert!(build_text("stream { server { listen 9000 ssl; return 1; ssl_certificate $nx.crt; ssl_certificate_key k.key; } }").is_err());
}

#[test]
fn stream_ssl_alpn_is_inherited_and_a_protocol_over_255_bytes_is_refused() {
    let c = build_text("stream { ssl_alpn a b; server { listen 9000; return 1; } server { listen 9001; return $ssl_alpn_protocol; ssl_alpn c; } }").unwrap();
    assert_eq!((c.stream[0].alpn.clone(), c.stream[1].alpn.clone()), (vec![b"a".to_vec(), b"b".to_vec()], vec![b"c".to_vec()]));
    let long = "x".repeat(256);
    assert_eq!(build_text(&format!("stream {{ server {{ listen 9000; return 1; ssl_alpn a {long}; }} }}")).unwrap_err(), "\"ssl_alpn\" directive protocol too long in t.conf:1");
}

#[test]
fn stream_ssl_options_and_conf_commands_are_read_and_replaced_as_a_whole() {
    let c = build_text("stream { ssl_protocols TLSv1.2; ssl_prefer_server_ciphers on; ssl_conf_command Options -SessionTicket; server { listen 9000; return 1; ssl_ciphers HIGH; } server { listen 9001; return 1; ssl_conf_command PrivateKey k.key; ssl_conf_command Certificate c.crt; } }").unwrap();
    assert_eq!((c.stream[0].protocols, c.stream[0].prefer, c.stream[0].ciphers.as_ref().map(|c| c.0.as_str())), ([true, false], true, Some("HIGH")));
    assert_eq!(c.stream[0].conf_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
    assert!(c.stream[1].conf_commands.len() == 2 && c.stream[1].conf_commands[1].1.ends_with("/c.crt"));
    assert_eq!(build_text("stream { server { listen 9000; return 1; ssl_protocols TLSv9; } }").unwrap_err(), "invalid value \"TLSv9\" in t.conf:1");
}

#[test]
fn stream_ssl_server_options_are_read_and_checked_as_nginx_does() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("stream-ssl.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("stream-ssl.key"), crate::http::tests::KEY).unwrap();
    std::fs::write(dir.join("stream-ssl.ticket"), [7u8; 80]).unwrap();
    let tls = "ssl_certificate stream-ssl.crt; ssl_certificate_key stream-ssl.key;";
    let build = |stream: &str, server: &str| build_text(&format!("stream {{ {tls} {stream} server {{ listen 127.0.0.1:9443 ssl; return 1; {server} }} }}"));
    let err = |stream: &str, server: &str| build(stream, server).err().unwrap_or_default();
    let all = "ssl_certificate_compression on; ssl_ecdh_curve X25519:prime256v1; ssl_session_ticket_key stream-ssl.ticket; ssl_session_timeout 1h;";
    for c in [build(all, "").unwrap(), build("", all).unwrap()] {
        let s = &c.stream[0];
        assert_eq!((s.compress, s.curves.as_deref(), s.ticket_keys.len(), s.sessions.timeout), (true, Some("X25519:prime256v1"), 1, 3600));
        assert!(!s.tls.as_ref().unwrap().config.cert_compressors.is_empty());
    }
    let plain = build("", "").unwrap();
    assert!(plain.stream[0].tls.as_ref().unwrap().config.cert_compressors.is_empty());
    assert_eq!(plain.stream[0].sessions.timeout, 300);
    assert_eq!(err("ssl_ecdh_curve nosuch;", ""), "SSL_CTX_set1_curves_list(\"nosuch\") failed");
    assert!(err("", "ssl_session_ticket_key nosuch.key;").starts_with("open() \""), "{}", err("", "ssl_session_ticket_key nosuch.key;"));
    assert!(build("ssl_session_ticket_key nosuch.key;", "ssl_session_ticket_key stream-ssl.ticket;").is_ok());
    assert!(err("ssl_session_tickets off;", "ssl_session_ticket_key nosuch.key;").starts_with("open() \""), "{}", err("ssl_session_tickets off;", "ssl_session_ticket_key nosuch.key;"));
    std::fs::create_dir_all(dir.join("stream-ssl.ticket.d")).unwrap();
    std::fs::write(dir.join("stream-ssl.empty"), b"").unwrap();
    for name in ["stream-ssl.ticket.d", "stream-ssl.empty"] {
        assert!(err("", &format!("ssl_session_ticket_key {name};")).ends_with(&format!("{name}\" must be 48 or 80 bytes in t.conf:1")), "{}", err("", &format!("ssl_session_ticket_key {name};")));
    }
    assert!(err("ssl_dhparam nosuch.pem;", "").starts_with("BIO_new_file(\""));
    assert!(build_text("stream { ssl_dhparam nosuch.pem; ssl_ecdh_curve nosuch; server { listen 127.0.0.1:9000; return 1; } }").is_ok());
    assert_eq!(err("ssl_stapling on;", "ssl_certificate_compression on;"), "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"");
    for (conf, e) in [
        ("ssl_certificate_compression maybe;", "invalid value \"maybe\" in \"ssl_certificate_compression\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("ssl_session_timeout x;", "\"ssl_session_timeout\" directive invalid value in t.conf:1"),
        ("ssl_session_timeout -1;", "\"ssl_session_timeout\" directive invalid value in t.conf:1"),
        ("ssl_dhparam a; ssl_dhparam b;", "\"ssl_dhparam\" directive is duplicate in t.conf:1"),
        ("ssl_ecdh_curve auto; ssl_ecdh_curve auto;", "\"ssl_ecdh_curve\" directive is duplicate in t.conf:1"),
        ("ssl_session_timeout 1; ssl_session_timeout 2;", "\"ssl_session_timeout\" directive is duplicate in t.conf:1"),
        ("ssl_session_timeout 1 2;", "invalid number of arguments in \"ssl_session_timeout\" directive in t.conf:1"),
    ] {
        assert_eq!(err(conf, ""), e, "{conf}");
        assert_eq!(err("", conf), e, "{conf}");
    }
}

#[test]
fn stream_proxy_ssl_ciphers_protocols_and_socket_keepalive_are_read_as_nginx_does() {
    let versions = |c: &rustls::ClientConfig| { let d = format!("{c:?}"); let v = &d[d.find("versions: [").unwrap()..]; let v = &v[..v.find(']').unwrap()]; (v.contains("TLSv1_2"), v.contains("TLSv1_3")) };
    let build = |stream: &str, server: &str| build_text(&format!("stream {{ {stream} server {{ listen 127.0.0.1:9000; proxy_pass 127.0.0.1:9001; {server} }} }}"));
    let tls12 = |c: &Config| c.stream[0].proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect::<Vec<_>>();
    let all = "proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; proxy_socket_keepalive on;";
    for c in [build(all, "").unwrap(), build("", all).unwrap(), build("proxy_ssl_protocols TLSv1.2; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; proxy_socket_keepalive on;", "proxy_ssl on;").unwrap()] {
        let s = &c.stream[0];
        assert!(s.socket_keepalive);
        let client = s.proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap();
        assert_eq!(versions(client), (true, false));
        assert_eq!(tls12(&c), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
    }
    let c = build("proxy_ssl on; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "proxy_ssl_protocols TLSv1.3;").unwrap();
    let client = c.stream[0].proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap();
    assert_eq!(versions(client), (false, true));
    assert_eq!(tls12(&c), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
    let c = build("proxy_ssl on;", "").unwrap();
    let client = c.stream[0].proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap();
    assert!(versions(client) == (true, true) && !c.stream[0].socket_keepalive);
    assert_eq!(tls12(&c).len(), 6);
    assert!(build("proxy_ssl_ciphers NOPE;", "").is_ok());
    let e = build("proxy_ssl_ciphers NOPE;", "proxy_ssl on;").unwrap_err();
    assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
    for (conf, e) in [
        ("proxy_socket_keepalive maybe;", "invalid value \"maybe\" in \"proxy_socket_keepalive\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("proxy_socket_keepalive on; proxy_socket_keepalive off;", "\"proxy_socket_keepalive\" directive is duplicate in t.conf:1"),
        ("proxy_ssl_protocols TLSv9;", "invalid value \"TLSv9\" in t.conf:1"),
        ("proxy_ssl_ciphers a; proxy_ssl_ciphers b;", "\"proxy_ssl_ciphers\" directive is duplicate in t.conf:1"),
        ("proxy_ssl_ciphers a b;", "invalid number of arguments in \"proxy_ssl_ciphers\" directive in t.conf:1"),
    ] {
        assert_eq!(build(conf, "").err().unwrap_or_default(), e, "{conf}");
        assert_eq!(build("", conf).err().unwrap_or_default(), e, "{conf}");
    }
}

#[test]
fn stream_ssl_client_verification_is_read_and_checked() {
    let c = build_text("stream { ssl_verify_client on; ssl_verify_depth 2; ssl_client_certificate ca.crt; ssl_ocsp leaf; server { listen 9000; return 1; ssl_ocsp_responder http://127.0.0.1:1; ssl_ocsp_cache off; } }").unwrap();
    let s = &c.stream[0];
    assert_eq!((s.verify, s.verify_depth, s.ocsp, s.ocsp_responder.as_deref(), s.ocsp_cache.as_deref()), (1, 2, Some(true), Some("http://127.0.0.1:1"), None));
    assert!(s.client_certificate.as_ref().is_some_and(|p| p.ends_with("ca.crt")));
    let refused = |text: &str| build_text(&format!("stream {{ server {{ listen 127.0.0.1:9000 ssl; return 1; ssl_reject_handshake on; {text} }} }}")).unwrap_err();
    assert_eq!(refused("ssl_verify_client on;"), "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client");
    assert_eq!(refused("ssl_verify_client optional_no_ca; ssl_ocsp on;"), "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"");
    assert_eq!(refused("ssl_verify_client optional_no_ca; ssl_ocsp_responder https://a; ssl_ocsp_cache off; ssl_ocsp yes;"), "invalid value \"yes\" in t.conf:1");
}

#[test]
fn stream_ssl_certificate_cache_is_inherited_and_turned_off_per_server() {
    let c = build_text("stream { ssl_certificate_cache max=4 valid=1s; server { listen 9000; return 1; } server { listen 9001; return 1; ssl_certificate_cache off; } }").unwrap();
    assert!(c.stream[0].certificate_cache.is_some() && c.stream[1].certificate_cache.is_none());
    assert_eq!(build_text("stream { server { listen 9000; return 1; ssl_certificate_cache inactive=1s; } }").unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter in t.conf:1");
}

#[test]
fn stream_ssl_password_file_is_inherited_by_a_server_without_one() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-stream-password-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["outer", "inner"] { std::fs::write(dir.join(name), "pw\n").unwrap() }
    let d = dir.display();
    let c = build_text(&format!("stream {{ ssl_password_file {d}/outer; server {{ listen 9000; return 1; }} server {{ listen 9001; return 1; ssl_password_file {d}/inner; }} }}"));
    std::fs::remove_dir_all(&dir).unwrap();
    let c = c.unwrap();
    let file = |i: usize| c.stream[i].password_file.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
    assert_eq!((file(0), file(1)), (Some("outer".into()), Some("inner".into())));
    assert!(build_text("stream { server { listen 9000; return 1; ssl_password_file; } }").is_err());
}

#[test]
fn stream_split_clients_is_read_into_the_maps_of_every_server() {
    let c = build_text("stream { split_clients $connection $Variant { 51.2% first; 10% second; * third; } server { listen 9000; return $variant; } }").unwrap();
    let splits = &c.stream[0].maps.2;
    assert_eq!(splits.len(), 1);
    assert_eq!((splits[0].0.as_str(), &splits[0].1), ("variant", &vec![crate::stream_proxy::Piece::Var("connection".into())]));
    assert_eq!(splits[0].2.iter().map(|p| p.1.as_str()).collect::<Vec<_>>(), ["first", "second", "third"]);
    assert_eq!(build_text("stream { split_clients $connection v { * a; } server { listen 9000; return 1; } }").unwrap_err(), "invalid variable name \"v\" in t.conf:1");
    assert_eq!(build_text("stream { split_clients $connection $v {\n60% a;\n50% b;\n} server { listen 9000; return 1; } }").unwrap_err(), "percent total is greater than 100% in t.conf:4");
    assert_eq!(build_text("stream { split_clients $nosuch $v {\n60% a;\n50% b;\n} server { listen 9000; return 1; } }").unwrap_err(), "percent total is greater than 100% in t.conf:4");
    assert_eq!(build_text("stream { split_clients $connection $v {\n* a;\n50% b;\n} server { listen 9000; return 1; } }").unwrap_err(), "percent total is greater than 100% in t.conf:4");
    assert_eq!(build_text("stream { split_clients $connection $v {\n60% a;\n50% b;\nx% c;\n} server { listen 9000; return 1; } }").unwrap_err(), "invalid percent value \"x%\" in t.conf:4");
    assert_eq!(build_text("stream { split_clients $connection $v {\n1.234% a;\n} server { listen 9000; return 1; } }").unwrap_err(), "invalid percent value \"1.234%\" in t.conf:2");
    assert!(build_text("stream { split_clients $connection $v { 1%; } server { listen 9000; return 1; } }").is_ok());
    assert_eq!(build_text("stream { split_clients $nosuch $v { * a; } server { listen 9000; return 1; } }").unwrap_err(), "unknown \"nosuch\" variable");
}

#[test]
fn stream_set_is_read_per_server_and_its_variables_are_known_in_every_server() {
    let c = build_text("stream { map 0 $m { default o; } server { listen 9000; return $m:$v; set $v $m; set $M new; } server { listen 9001; return $v; } }").unwrap();
    let var = |n: &str| vec![crate::stream_proxy::Piece::Var(n.into())];
    assert_eq!(c.stream[0].sets, [("v".to_string(), var("m")), ("m".to_string(), vec![crate::stream_proxy::Piece::Text("new".into())])]);
    assert_eq!(c.stream[1].ret, Some(var("v")));
    assert!(c.stream[1].sets.is_empty());
    assert_eq!(build_text("stream { server { listen 9000; return 1; set v 1; } }").unwrap_err(), "invalid variable name \"v\" in t.conf:1");
    assert_eq!(build_text("stream { server { listen 9000; return 1; set $Remote_Addr 1; } }").unwrap_err(), "the duplicate \"Remote_Addr\" variable in t.conf:1");
    assert!(build_text("stream { set $v 1; server { listen 9000; return 1; } }").is_err());
}

#[test]
fn stream_geoip_databases_are_checked_as_nginx_checks_them() {
    let dir = std::env::temp_dir().join(format!("twinx-stream-geoip-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let country = dir.join("country.dat");
    std::fs::write(&country, [0; 12]).unwrap();
    let path = country.display();
    let server = "server { listen 9000; return \"$geoip_country_code $geoip_city $geoip_org\"; }";
    let c = build_text(&format!("stream {{ geoip_country {path}; {server} }}")).unwrap();
    assert!(c.stream[0].ret.as_ref().unwrap().iter().any(|p| *p == crate::stream_proxy::Piece::Var("geoip_country_code".into())));
    assert!(build_text(&format!("stream {{ geoip_country {path} utf8; {server} }}")).is_ok());
    let missing = dir.join("missing.dat");
    let cases = [
        (format!("stream {{ geoip_country {}; {server} }}", missing.display()), format!("GeoIP_open(\"{}\") failed in t.conf:1", missing.display())),
        (format!("stream {{ geoip_country {path} latin1; {server} }}"), "invalid parameter \"latin1\" in t.conf:1".to_string()),
        (format!("stream {{ geoip_city {path}; {server} }}"), format!("invalid GeoIP City database \"{path}\" type:1 in t.conf:1")),
        (format!("stream {{ geoip_org {path}; {server} }}"), format!("invalid GeoIP database \"{path}\" type:1 in t.conf:1")),
        (format!("stream {{ geoip_country {path};\ngeoip_country {path}; {server} }}"), "\"geoip_country\" directive is duplicate in t.conf:2".to_string()),
        (format!("stream {{ server {{ listen 9000; return 1; geoip_country {path}; }} }}"), "\"geoip_country\" directive is not allowed here in t.conf:1".to_string()),
        (format!("stream {{ geoip_country {path}; server {{ listen 9000; return 1; set $geoip_org 1; }} }}"), "the duplicate \"geoip_org\" variable in t.conf:1".to_string()),
    ];
    for (text, error) in cases {
        assert_eq!(build_text(&text).unwrap_err(), error, "{text}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn stream_servers_take_proxy_buffer_size_and_tcp_nodelay_from_the_stream_block() {
    let c = build_text("stream { proxy_buffer_size 1; tcp_nodelay off; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; tcp_nodelay on; proxy_buffer_size 4k; } }").unwrap();
    assert_eq!((c.stream[0].buffer, c.stream[0].nodelay, c.stream[1].buffer, c.stream[1].nodelay), (1, false, 4096, true));
    let c = build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap();
    assert_eq!((c.stream[0].buffer, c.stream[0].nodelay), (16384, true));
}

#[test]
fn stream_proxy_downstream_and_upstream_buffer_set_proxy_buffer_size_with_a_warning() {
    let c = build_text("stream { proxy_downstream_buffer 1k; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_upstream_buffer 512; } }").unwrap();
    assert_eq!((c.stream[0].buffer, c.stream[1].buffer), (1024, 512));
    assert_eq!(c.warnings, [
        "the \"proxy_downstream_buffer\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in t.conf:1",
        "the \"proxy_upstream_buffer\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in t.conf:1",
    ]);
    assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_buffer_size 1k; proxy_upstream_buffer 512; } }").unwrap_err(), "\"proxy_upstream_buffer\" directive is duplicate in t.conf:1");
    assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_downstream_buffer 1k; proxy_upstream_buffer 512; } }").unwrap_err(), "\"proxy_upstream_buffer\" directive is duplicate in t.conf:1");
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_downstream_buffer x; } }").is_err());
}

#[test]
fn stream_proxy_protocol_and_ssl_handshake_timeouts_default_to_30s_and_60s_and_are_set_per_server() {
    let c = build_text("stream { proxy_protocol_timeout 2s; server { listen 9000 proxy_protocol; return 1; } server { listen 9001; return 1; proxy_protocol_timeout 1s; ssl_handshake_timeout 500ms; } }").unwrap();
    let of = |i: usize| (c.stream[i].proxy_protocol_timeout, c.stream[i].ssl_handshake_timeout);
    assert_eq!((of(0), of(1)), ((Duration::from_secs(2), Duration::from_secs(60)), (Duration::from_secs(1), Duration::from_millis(500))));
    let c = build_text("stream { server { listen 9000; return 1; } }").unwrap();
    assert_eq!((c.stream[0].proxy_protocol_timeout, c.stream[0].ssl_handshake_timeout), (Duration::from_secs(30), Duration::from_secs(60)));
    assert!(build_text("stream { server { listen 9000; return 1; ssl_handshake_timeout x; } }").is_err());
}

#[test]
fn stream_next_upstream_is_on_by_default_and_set_per_server() {
    let c = build_text("stream { upstream u { server 127.0.0.1:9002; } proxy_next_upstream_tries 2; server { listen 9000; proxy_pass u; proxy_next_upstream off; proxy_next_upstream_timeout 3s; } server { listen 9001; proxy_pass u; } }").unwrap();
    let next = |i: usize| (c.stream[i].next_upstream, c.stream[i].next_upstream_tries, c.stream[i].next_upstream_timeout);
    assert_eq!((next(0), next(1)), ((false, 2, Duration::from_secs(3)), (true, 2, Duration::ZERO)));
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_next_upstream_tries x; } }").unwrap_err().starts_with("\"proxy_next_upstream_tries\" directive invalid number"));
    let c = build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl off; } }").unwrap();
    assert_eq!((c.stream[0].proxy_ssl.is_some(), c.stream[1].proxy_ssl.is_some()), (true, false));
    let c = build_text("stream { proxy_ssl on; proxy_ssl_session_reuse off; ssl_session_cache builtin; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_session_reuse on; ssl_session_cache off; } }").unwrap();
    let ssl = |i: usize| (c.stream[i].proxy_ssl.is_some(), c.stream[i].proxy_ssl_reuse, c.stream[i].sessions.cache);
    assert_eq!((ssl(0), ssl(1)), ((true, false, true), (true, true, false)));
    assert!(!Arc::ptr_eq(c.stream[0].proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap(), c.stream[1].proxy_ssl.as_ref().and_then(|s| s.get()).map(|c| &c.0).unwrap()));
    let c = build_text("stream { proxy_ssl_certificate c.crt; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_password_file p; } }").unwrap();
    assert!(c.stream[0].proxy_ssl.is_none() && c.stream[0].proxy_ssl_files.0 == Some(vec![crate::stream_proxy::Piece::Text("c.crt".into())]) && c.stream[0].proxy_ssl_files.2.is_some());
    let c = build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_server_name on; proxy_ssl_name x${server_port}x; } server { listen 9001; proxy_pass 127.0.0.1:1; } }").unwrap();
    assert!(c.stream[0].proxy_ssl_server_name && c.stream[0].proxy_ssl_name.as_ref().is_some_and(|p| p.len() == 3) && c.stream[0].pass_name.as_deref() == Some("127.0.0.1:1"));
    assert!(!c.stream[1].proxy_ssl_server_name && c.stream[1].proxy_ssl_name.is_none());
    let c = build_text("stream { proxy_ssl on; proxy_ssl_verify on; proxy_ssl_verify_depth 2; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_trusted_certificate t.crt; proxy_ssl_crl c.pem; } }");
    assert!(c.is_err_and(|e| e.contains("t.crt")));
    assert_eq!(build_text("stream { proxy_ssl on; proxy_ssl_verify on; server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap_err(), "no proxy_ssl_trusted_certificate for proxy_ssl_verify");
    let c = build_text("stream { proxy_ssl_verify on; server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap();
    assert!(c.stream[0].proxy_ssl.is_none() && c.stream[0].proxy_ssl_verify.0);
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_verify_depth x; } }").unwrap_err().starts_with("\"proxy_ssl_verify_depth\" directive invalid number"));
    let c = build_text("stream { server_names_hash_bucket_size 64; server { listen 9000; server_name .a.example.com b; server_name ~^(?<x>c)$; return $x$server_name; } server { listen 9000; server_name ~^C$; return $server_name; } }").unwrap();
    assert!(c.stream[0].server_name == "a.example.com" && c.stream[0].names.len() == 2 && c.stream[0].name_regexes.len() == 1 && c.stream[1].server_name == "~^C$");
    assert!(build_text("stream { server { listen 9000; server_name ~; return x; } }").unwrap_err().starts_with("empty regex in server name"));
    assert_eq!(build_text("stream { server { listen 9000; server_name a/b */x; return x; } }").unwrap_err(), "server name \"*/x\" is invalid in t.conf:1");
    assert_eq!(build_text("stream { server { listen 9000; server_name .; return x; } }").unwrap_err(), "server name \".\" is invalid in t.conf:1");
    let c = build_text("stream { resolver 127.0.0.1:5353; resolver_timeout 5s; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; resolver 127.0.0.1:5354; } }").unwrap();
    assert!(c.stream[0].resolver.is_some() && c.stream[0].resolver_timeout == Duration::from_secs(5) && c.stream[1].resolver.is_some());
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; resolver_timeout x; } }").is_err());
    let c = build_text("stream { proxy_ssl_conf_command Options -SessionTicket; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_conf_command Certificate o.crt; proxy_ssl_conf_command PrivateKey o.key; } }").unwrap();
    assert_eq!(c.stream[0].proxy_ssl_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
    assert!(c.stream[1].proxy_ssl_commands.len() == 2 && c.stream[1].proxy_ssl_commands[0].1.ends_with("/o.crt"));
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl on; proxy_ssl_conf_command Certificate /nonexistent/o.crt; proxy_ssl_conf_command PrivateKey /nonexistent/o.key; } }").is_err());
    let c = build_text("stream { proxy_ssl on; proxy_ssl_certificate $ssl_server_name.crt; proxy_ssl_certificate_key $ssl_server_name.key; proxy_ssl_certificate_cache max=4; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_certificate_cache off; } }").unwrap();
    assert!(c.stream[0].proxy_ssl.is_some() && c.stream[0].proxy_ssl_vars.is_some() && c.stream[0].proxy_ssl_cache.is_some());
    assert!(c.stream[1].proxy_ssl_vars.is_some() && c.stream[1].proxy_ssl_cache.is_none());
    assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_certificate_cache valid=1s; } }").unwrap_err(), "\"proxy_ssl_certificate_cache\" must have the \"max\" parameter in t.conf:1");
    assert!(build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_certificate /nonexistent/c.crt; proxy_ssl_certificate_key /nonexistent/c.key; } }").is_err());
    assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_next_upstream error; } }").unwrap_err().starts_with("invalid value \"error\""));
}

#[test]
fn stream_servers_pass_connections_on() {
    let c = build_text("stream { proxy_protocol on; proxy_timeout 5s; server { listen 127.0.0.1:9000; listen 9001; proxy_pass [::1]:9002; proxy_connect_timeout 1s; } server { listen 127.0.0.1:9003; proxy_pass 127.0.0.1:9004; proxy_protocol off; } }").unwrap();
    let s = &c.stream[0];
    assert_eq!(s.listen, ["127.0.0.1:9000".parse::<SocketAddr>().unwrap(), "0.0.0.0:9001".parse().unwrap()]);
    assert_eq!((s.pass, s.proxy_protocol, s.timeout, s.connect_timeout), (Some("[::1]:9002".parse().unwrap()), true, Duration::from_secs(5), Duration::from_secs(1)));
    assert_eq!((c.stream[1].proxy_protocol, c.stream[1].timeout), (false, Duration::from_secs(5)));
    let err = |t: &str| build_text(t).unwrap_err();
    assert!(build_text("stream { server { listen 127.0.0.1:9000; } }").is_ok());
    assert_eq!(err("stream { server { proxy_pass 127.0.0.1:1; } }"), "no \"listen\" is defined for server in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1; } }"), "\"proxy_pass\" to the upstream \"127.0.0.1\" is not implemented by twinx in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:x; } }"), "invalid port in upstream \"127.0.0.1:x\" in t.conf:1");
    let c = build_text("stream { proxy_responses 1; server { listen 127.0.0.1:9000 udp; listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_requests 2; } }").unwrap();
    assert_eq!((c.stream[0].udp_listen.as_slice(), c.stream[0].listen.as_slice(), c.stream[0].requests, c.stream[0].responses), (&["127.0.0.1:9000".parse::<SocketAddr>().unwrap()][..], &["127.0.0.1:9000".parse::<SocketAddr>().unwrap()][..], 2, Some(1)));
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp ssl; proxy_pass 127.0.0.1:1; } }"), "\"listen\" directive \"ssl\" parameter is incompatible with \"udp\" in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp ssl backlog=10; proxy_pass 127.0.0.1:1; } }"), "\"listen\" directive \"backlog\" parameter is incompatible with \"udp\" in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp so_keepalive=off multipath; proxy_pass 127.0.0.1:1; } }"), "\"listen\" directive \"multipath\" parameter is incompatible with \"udp\" in t.conf:1");
    let c = build_text("stream { server { listen 127.0.0.1:9000 udp rcvbuf=64k sndbuf=32k reuseport; proxy_pass 127.0.0.1:1; } }").unwrap();
    assert_eq!(c.stream[0].udp_sockets[0].1.buffers, [Some(65536), Some(32768)]);
    assert!(c.stream[0].udp_sockets[0].1.reuseport);
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp; listen 127.0.0.1:9000 udp; proxy_pass 127.0.0.1:1; } }"), "a duplicate listen 127.0.0.1:9000 in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; return $ssl_curve; } }"), "the value of $ssl_curve is not known: twinx does not provide it in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; userid_p3p x; } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; } }"), "a duplicate listen 127.0.0.1:9000 in t.conf:1");
}

#[test]
fn stream_pass_without_port_or_address_is_refused_as_nginx_refuses_it() {
    let err = |a: &str| build_text(&format!("stream {{ server {{ listen 127.0.0.1:9000; pass {a}; }} }}")).unwrap_err();
    for a in ["127.0.0.1", "[::1]", "0.0.0.0"] {
        assert_eq!(err(a), "\"pass\" directive has no port in t.conf:1", "{a}");
    }
    for a in ["localhost", "db.example:5432", "9000", "255.255.255.255:9000", "127.0.0.01x:1"] {
        assert_eq!(err(a), "\"pass\" directive has no addresses in t.conf:1", "{a}");
    }
    assert!(build_text("stream { server { listen 127.0.0.1:9000; pass [::1]:9001; } }").is_ok());
}

#[test]
fn stream_servers_share_addresses_by_name_and_pass_connections_to_listening_ports() {
    let c = build_text("stream { ssl_preread on; server { listen 127.0.0.1:9000; server_name Default *.example.com; pass 127.0.0.1:9001; } server { listen 127.0.0.1:9000; server_name sni; pass unix:/tmp/x; ssl_preread off; } geo $to { default 127.0.0.1:1; } server { listen 127.0.0.1:9002; pass $to; } }").unwrap();
    let text = |p: &str| vec![crate::stream_proxy::Piece::Text(p.into())];
    assert_eq!((&c.stream[0].names, &c.stream[0].pass_to, c.stream[0].preread), (&vec!["default".to_string(), "*.example.com".into()], &Some(text("127.0.0.1:9001")), true));
    assert_eq!((&c.stream[1].pass_to, c.stream[1].preread, &c.stream[1].listen), (&Some(text("unix:/tmp/x")), false, &c.stream[0].listen));
    assert_eq!(c.stream[2].pass_to, Some(vec![crate::stream_proxy::Piece::Var("to".into())]));
    let c = build_text("stream { upstream u { server 127.0.0.1:1; } server { listen 127.0.0.1:9000; proxy_pass $server_port; } }").unwrap();
    assert_eq!((c.stream[0].pass_var.clone(), c.stream[0].groups.len()), (Some(vec![crate::stream_proxy::Piece::Var("server_port".into())]), 1));
    let err = |t: &str| build_text(t).unwrap_err();
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; pass 127.0.0.1; } }"), "\"pass\" directive has no port in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; pass 127.0.0.1:1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
    let c = build_text("stream { ssl_stapling on; ssl_stapling_verify on; server { listen 127.0.0.1:9000; ssl_stapling_responder http://127.0.0.1:1/; ssl_stapling_file r.der; return 1; } server { listen 127.0.0.1:9001; ssl_stapling off; return 1; } }").unwrap();
    assert_eq!(c.stream[0].stapling, (true, crate::tls::Stapling { verify: true, responder: Some("http://127.0.0.1:1/".into()), file: Some(c.stream[0].stapling.1.file.clone().unwrap()) }));
    assert!(c.stream[0].stapling.1.file.as_ref().unwrap().ends_with("r.der"));
    assert_eq!(c.stream[1].stapling, (false, crate::tls::Stapling { verify: true, responder: None, file: None }));
    let c = build_text("stream { server { listen 127.0.0.1:9000; listen 127.0.0.1:9001 proxy_protocol; return 1; } server { listen 127.0.0.1:9000 default_server; listen 127.0.0.1:9001; server_name b; return 1; } }").unwrap();
    assert_eq!((&c.stream[0].defaults, &c.stream[1].defaults), (&vec![], &vec!["127.0.0.1:9000".parse().unwrap()]));
    assert_eq!(c.stream[1].proxy_protocol_listen, ["127.0.0.1:9001".parse().unwrap()]);
    let c = build_text("stream { server { listen 127.0.0.1:9000 udp default_server; return 1; } server { listen 127.0.0.1:9000 default_server; listen 127.0.0.1:9000 udp; server_name b; return 1; } }").unwrap();
    assert_eq!((&c.stream[0].defaults, &c.stream[0].udp_defaults, &c.stream[1].defaults, &c.stream[1].udp_defaults), (&vec![], &vec!["127.0.0.1:9000".parse().unwrap()], &vec!["127.0.0.1:9000".parse().unwrap()], &vec![]));
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 default_server; return 1; }\nserver { listen 127.0.0.1:9000 default_server; server_name b; return 1; } }"), "a duplicate default server for 127.0.0.1:9000 in t.conf:2");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 backlog=10 default_server; return 1; }\nserver { listen 127.0.0.1:9000 bind default_server; server_name b; return 1; } }"), "duplicate listen options for 127.0.0.1:9000 in t.conf:2");
    assert!(build_text("stream { server { listen 127.0.0.1:9000 backlog=10; return 1; } server { listen 127.0.0.1:9000; listen 127.0.0.1:9000 udp bind; server_name b; return 1; } server { listen 127.0.0.1:9000 udp; server_name c; return 1; } }").is_ok());
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000 default_server; server_name b; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
    let c = build_text("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000; server_name v; ssl_reject_handshake on; return 1; } }").unwrap();
    assert!(c.stream.iter().all(|s| s.reject_handshake && s.tls.is_none()));
    assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000; server_name v; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; return 1; }\nserver { listen 127.0.0.1:9000 ssl; server_name v; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; pass 127.0.0.1:1; ssl_preread maybe; } }"), "invalid value \"maybe\" in \"ssl_preread\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn stream_access_rules_are_inherited_unless_a_server_has_its_own() {
    let c = build_text("stream { deny 10.0.0.0/8; server { listen 127.0.0.1:9000; return x; } server { listen 127.0.0.1:9001; return x; allow unix:; deny all; } }").unwrap();
    assert_eq!(c.stream[0].access, [(crate::geo::net("10.0.0.0/8"), false)]);
    assert_eq!(c.stream[1].access, [(Some(crate::geo::unix()), true), (None, false)]);
    assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; return x; allow 1.2.3; } }").unwrap_err(), "invalid parameter \"1.2.3\" in t.conf:1");
}

#[test]
fn stream_logs_maps_and_rates_are_read() {
    let dir = std::env::temp_dir().join(format!("twinx-stream-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let text = format!("stream {{ log_format a $remote_addr:$logme; access_log {0}/all.log a; map $server_port $logme {{ 9001 1; default 0; }} proxy_download_rate 2; \
        server {{ listen 127.0.0.1:9000; return x; access_log off; proxy_upload_rate 1k; }} \
        server {{ listen 127.0.0.1:9001; return x; access_log {0}/gz.log a gzip flush=1s if=$logme; access_log {0}/v_$bytes_sent.log a; }} \
        server {{ listen 127.0.0.1:9002; return $logme; proxy_download_rate $logme; }} }}", dir.display());
    let c = build_text(&text).unwrap();
    let [off, own, inherited] = [&c.stream[0], &c.stream[1], &c.stream[2]];
    assert!(off.logs.is_empty());
    let text = |t: &str| vec![crate::stream_proxy::Piece::Text(t.into())];
    assert_eq!((&off.download_rate, &off.upload_rate, &own.upload_rate), (&text("2"), &text("1024"), &Vec::new()));
    assert_eq!(inherited.download_rate, [crate::stream_proxy::Piece::Var("logme".into())]);
    assert_eq!(own.logs.len(), 2);
    assert_eq!((own.logs[0].gzip, own.logs[0].condition.clone()), (Some(1), Some(vec![crate::stream_proxy::Piece::Var("logme".into())])));
    assert!(matches!(own.logs[1].target, crate::stream_proxy::Target::Path(_)));
    assert!(matches!(inherited.logs[..], [ref l] if matches!(l.target, crate::stream_proxy::Target::File(_))));
    assert!(dir.join("all.log").exists() && dir.join("gz.log").exists());
    assert_eq!(c.stream[0].maps.0.len(), 1);
    let err = |t: &str| build_text(t).unwrap_err();
    assert_eq!(err("stream { server { listen 127.0.0.1:9000; return x; access_log /dev/null nosuch; } }"), "unknown log format \"nosuch\" in t.conf:1");
    assert_eq!(err("stream { log_format a x; log_format a y; }"), "duplicate \"log_format\" name \"a\" in t.conf:1");
    assert_eq!(err("stream { log_format a x; server { listen 127.0.0.1:9000; return x; access_log /dev/null a flush=1s; } }"), "no buffer is defined for access_log \"/dev/null\" in t.conf:1");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stream_upstreams_and_error_logs_are_read() {
    let c = build_text("stream { upstream u { server 127.0.0.1:1 weight=2 max_fails=3 fail_timeout=5s; server 127.0.0.1:2 down; server 127.0.0.1:3 backup; } error_log /dev/null info; \
        server { listen 127.0.0.1:9000; proxy_pass U; } server { listen 127.0.0.1:9001; proxy_pass 127.0.0.1:4; error_log /dev/null warn; error_log stderr error; } }").unwrap();
    let g = c.stream[0].group.as_ref().unwrap();
    assert_eq!((g.name.as_str(), g.peers.len(), g.peers[0].weight, g.peers[1].down, g.peers[2].backup), ("u", 3, 2, true, true));
    assert_eq!(c.stream[0].error_log.iter().map(|l| l.1).collect::<Vec<_>>(), [1]);
    assert_eq!(c.stream[1].error_log.iter().map(|l| l.1).collect::<Vec<_>>(), [3, 4]);
    let err = |t: &str| build_text(t).unwrap_err();
    assert_eq!(err("stream { upstream u { server 127.0.0.1; } }"), "no port in upstream \"127.0.0.1\" in t.conf:1");
    assert_eq!(err("stream { upstream u { server 127.0.0.1:1 weight=0; } }"), "invalid parameter \"weight=0\" in t.conf:1");
    assert_eq!(err("stream { upstream u { server 127.0.0.1:1; } upstream U { server 127.0.0.1:1; } }"), "duplicate upstream \"U\" in t.conf:1");
    let c = build_text("stream { upstream u { server 127.0.0.1:1 max_conns=3; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    assert_eq!(c.stream[0].group.as_ref().unwrap().peers[0].max_conns, 3);
    assert_eq!(err("stream { upstream u { server 127.0.0.1:1 max_conns=x; } }"), "invalid parameter \"max_conns=x\" in t.conf:1");
    let c = build_text("stream { resolver 127.0.0.1:5353 valid=1s; upstream u { zone z 1m; server example.net:80 resolve max_fails=0; server 127.0.0.1:1 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    let g = c.stream[0].group.as_ref().unwrap();
    assert_eq!((g.peers.len(), g.resolving.len(), g.resolving[0].host.as_str(), g.resolving[0].port, g.resolving[0].peer.max_fails), (1, 1, "example.net", 80, 0));
    assert!(g.resolver.is_some());
    let c = build_text("stream { resolver 127.0.0.1:5353; upstream u { zone z 1m; server a.net:80 resolve; } upstream u2 { zone z2 1m; server a.net:80 resolve; } upstream u3 { zone z3 1m; resolver 127.0.0.1:5353; server a.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } server { listen 127.0.0.1:9001; proxy_pass u2; } server { listen 127.0.0.1:9002; proxy_pass u3; } }").unwrap();
    let resolver = |i: usize| c.stream[i].group.as_ref().unwrap().resolver.as_ref().unwrap().0.clone();
    assert!(Arc::ptr_eq(&resolver(0), &resolver(1)) && Arc::ptr_eq(&resolver(0), c.stream[2].resolver.as_ref().unwrap()));
    assert!(!Arc::ptr_eq(&resolver(0), &resolver(2)));
    assert!(build_text("stream { upstream u { zone z 1m; resolver 127.0.0.1; resolver_timeout 2s; server example.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap().stream[0].group.as_ref().unwrap().resolver.as_ref().is_some_and(|r| r.1 == Duration::from_secs(2)));
    assert_eq!(err("stream { resolver 127.0.0.1; upstream u { server example.net:80 resolve; } }"), "resolving names at run time requires upstream \"u\" in t.conf:1 to be in shared memory");
    assert_eq!(err("stream { upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
    assert_eq!(err("stream {\nresolver 127.0.0.1;\nupstream u {\nserver example.net:80 resolve;\n}\n}"), "resolving names at run time requires upstream \"u\" in t.conf:3 to be in shared memory");
    assert_eq!(err("stream {\nupstream u {\nzone z 1m;\nserver example.net:80 resolve;\n}\n}"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:2");
    assert_eq!(err("stream { upstream u { zone z 1m; server example.net resolve; } }"), "no port in upstream \"example.net\" in t.conf:1");
    let c = build_text("stream { resolver 127.0.0.1; upstream u { zone z 1m; server example.net resolve service=http; server example.org resolve service=_ldap._udp; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    let g = c.stream[0].group.as_ref().unwrap();
    assert_eq!(g.resolving.iter().map(|r| r.service.as_deref()).collect::<Vec<_>>(), [Some("http"), Some("_ldap._udp")]);
    assert_eq!(err("stream { upstream u { server example.net service=http; } }"), "service upstream \"example.net\" requires \"resolve\" parameter in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1m; server example.net:80 resolve service=http; } }"), "service upstream \"example.net:80\" may not have port in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1m; server 127.0.0.1 resolve service=http; } }"), "service upstream \"127.0.0.1\" requires domain name in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1m; server example.net resolve service=; } }"), "service is empty in t.conf:1");
    assert_eq!(err("stream { upstream u { proxy_timeout 1s; } }"), "\"proxy_timeout\" directive is not allowed here in t.conf:1");
    let c = build_text("stream { upstream u { hash $remote_addr consistent; server 127.0.0.1:1; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::Consistent(_, ref p) if p.len() == 160));
    assert_eq!(err("stream { upstream u { hash $remote_addr ketama; server 127.0.0.1:1; } }"), "invalid parameter \"ketama\" in t.conf:1");
    let c = build_text("stream { upstream u { least_conn; server 127.0.0.1:1; server 127.0.0.1:2 backup; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::LeastConn));
    assert_eq!(err("stream { upstream u { least_conn 1; server 127.0.0.1:1; } }"), "invalid number of arguments in \"least_conn\" directive in t.conf:1");
    assert_eq!(err("stream { upstream u { hash; server 127.0.0.1:1; } }"), "invalid number of arguments in \"hash\" directive in t.conf:1");
    assert_eq!(err("stream { upstream u { hash $remote_addr; server 127.0.0.1:1 backup; } }"), "balancing method does not support parameter \"backup\" in t.conf:1");

    let c = build_text("stream { upstream u { zone z 1m; random two least_conn; server 127.0.0.1:1; } upstream v { zone z; random; server 127.0.0.1:2; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::Random(true)));
    assert_eq!(err("stream { upstream u { random three; server 127.0.0.1:1; } }"), "invalid parameter \"three\" in t.conf:1");
    assert_eq!(err("stream { upstream u { random two most_conn; server 127.0.0.1:1; } }"), "invalid parameter \"most_conn\" in t.conf:1");
    assert_eq!(err("stream { upstream u { random; server 127.0.0.1:1 backup; } }"), "balancing method does not support parameter \"backup\" in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1k; server 127.0.0.1:1; } }"), "zone \"z\" is too small in t.conf:1");
    assert_eq!(err("stream { upstream u { zone \"\" 64k; server 127.0.0.1:1; } }"), "invalid zone name \"\" in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1x; server 127.0.0.1:1; } }"), "invalid zone size \"1x\" in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z 1m; server 127.0.0.1:1; } upstream v { zone z 2m; server 127.0.0.1:1; } }"), "the size 2097152 of shared memory zone \"z\" conflicts with already declared size 1048576 in t.conf:1");
    assert_eq!(err("stream { upstream u { zone z; server 127.0.0.1:1; } }"), "zero size shared memory zone \"z\"");
}

#[test]
fn resolver_timeout_millis() {
    let c = build_text("stream { resolver 127.0.0.1:5353; resolver_timeout 200ms; server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap();
    assert_eq!(c.stream[0].resolver_timeout, Duration::from_millis(200));
    let c = build_text("stream { upstream u { zone z 1m; resolver 127.0.0.1; resolver_timeout 200ms; server example.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
    assert_eq!(c.stream[0].group.as_ref().unwrap().resolver.as_ref().unwrap().1, Duration::from_millis(200));
}

#[test]
fn a_stream_server_block_is_read_into_plain_data() {
    use crate::conf::stream::stream_server;
    let block = parse("server {\nlisten 127.0.0.1:9000 ssl default_server;\nlisten 127.0.0.1:9001 udp reuseport;\nlisten 127.0.0.1:9002 proxy_protocol accept_filter=dataready;\nreturn 1;\n}", Path::new("t.conf")).unwrap();
    let mut ignored = Vec::new();
    let server = stream_server(&crate::host::Os, &block[0], &Default::default(), &mut Default::default(), &mut Vec::new(), &mut ignored, false).unwrap();
    let [a, b, c] = [9000, 9001, 9002].map(|port| Socket::from(SocketAddr::from(([127, 0, 0, 1], port))));
    assert_eq!((server.listen.clone(), server.udp_listen.clone(), server.ssl_listen.clone(), server.proxy_protocol_listen.clone(), server.defaults.clone()), (vec![a.clone(), c.clone()], vec![b.clone()], vec![a.clone()], vec![c.clone()], vec![a.clone()]));
    assert_eq!(server.binds, [(b, true), (c, false)]);
    assert_eq!((server.sockets.len(), server.udp_sockets.len()), (0, 1));
    assert_eq!(ignored, ["accept filters \"accept_filter=dataready\" are not supported on this platform, ignored in t.conf:4"]);
    assert_eq!(stream_server(&crate::host::Os, &block[0], &[(a, false)].into(), &mut Default::default(), &mut Vec::new(), &mut ignored, false).unwrap_err(), "a duplicate default server for 127.0.0.1:9000 in t.conf:2");
    let empty = parse("server {\nreturn 1;\n}", Path::new("t.conf")).unwrap();
    assert_eq!(stream_server(&crate::host::Os, &empty[0], &Default::default(), &mut Default::default(), &mut Vec::new(), &mut ignored, false).unwrap_err(), "no \"listen\" is defined for server in t.conf:1");
}

#[test]
fn a_stream_upstream_block_is_read_into_plain_data() {
    use crate::conf::stream::stream_upstream_block;
    let block = parse("upstream u {\nzone z 1m;\nhash $remote_addr consistent;\nresolver 127.0.0.1;\nresolver_timeout 2s;\nserver 127.0.0.1:8081 weight=2;\nserver 127.0.0.1:8082 down;\nserver example.net:80 resolve;\n}", Path::new("t.conf")).unwrap();
    let mut zones = std::collections::HashMap::new();
    let mut resolvers = Vec::new();
    let plain = stream_upstream_block(&crate::host::Os, &block[0], &[], &mut zones, &mut crate::config::Notes::default(), &mut |r| { resolvers.push(r.at.clone()); Ok(()) }).unwrap();
    assert_eq!(resolvers, ["t.conf:4"]);
    assert_eq!(plain.name, "u");
    assert_eq!(plain.peers.iter().map(|p| (p.addr.to_string(), p.weight, p.down)).collect::<Vec<_>>(), [("127.0.0.1:8081".to_string(), 2, false), ("127.0.0.1:8082".to_string(), 1, true)]);
    assert_eq!(plain.resolving.iter().map(|(r, at)| (r.host.as_str(), r.port, at.as_str())).collect::<Vec<_>>(), [("example.net", 80, "t.conf:8")]);
    let crate::stream_proxy::Balance::Consistent(key, points) = &plain.balance else { panic!("{:?}", plain.balance) };
    assert!(!key.is_empty() && points.is_empty());
    assert_eq!(plain.zone, Some(("z".to_string(), 1 << 20)));
    assert_eq!(plain.resolver_timeout, Some(Duration::from_secs(2)));
    assert_eq!(zones.get("z"), Some(&(1 << 20)));
    let mut before = crate::stream_proxy::Group::new("u".into(), plain.peers.iter().cloned().map(crate::stream_proxy::built).collect());
    before.balance = crate::stream_proxy::Balance::Consistent(key.clone(), crate::stream_proxy::points(&plain.peers).unwrap());
    before.resolving = plain.resolving.iter().map(|(r, _)| crate::stream_proxy::built_resolving(r.clone())).collect();
    assert_eq!(format!("{:?}", crate::conf::stream_build::built_group(plain, &Default::default())), format!("{before:?}"));
    let empty = parse("upstream u {\nzone z 1m;\n}", Path::new("t.conf")).unwrap();
    assert_eq!(stream_upstream_block(&crate::host::Os, &empty[0], &[], &mut zones, &mut crate::config::Notes::default(), &mut |_| Ok(())).unwrap_err(), "no servers are inside upstream in t.conf:3");
    let clash = parse("upstream v {\nserver 127.0.0.1:1;\nzone z 2m;\n}", Path::new("t.conf")).unwrap();
    assert_eq!(stream_upstream_block(&crate::host::Os, &clash[0], &[], &mut zones, &mut crate::config::Notes::default(), &mut |_| Ok(())).unwrap_err(), "the size 2097152 of shared memory zone \"z\" conflicts with already declared size 1048576 in t.conf:3");
}

#[test]
fn stream_plain_level_values_are_inherited_by_servers_and_applied_as_before() {
    use crate::conf::stream::{stream_level_plain, StreamLevel};
    let block = parse("proxy_timeout 5s;\nproxy_connect_timeout 2s;\ntcp_nodelay off;\nserver {\nlisten 9000;\nproxy_timeout 7s;\nreturn a;\n}\nserver {\nlisten 9001;\nreturn b;\n}", Path::new("t.conf")).unwrap();
    let mut obsolete = Vec::new();
    let mut top = StreamLevel::default();
    for d in block.iter().filter(|d| d.name != "server") { assert!(stream_level_plain(&crate::host::Os, &mut top, d, &[], &mut obsolete, &mut crate::config::Notes::default()).unwrap()) }
    let levels: Vec<StreamLevel> = block.iter().filter(|d| d.name == "server").map(|d| {
        let mut level = top.clone();
        for e in d.block.as_deref().unwrap_or_default().iter().filter(|e| e.name != "listen") { assert!(stream_level_plain(&crate::host::Os, &mut level, e, &[], &mut obsolete, &mut crate::config::Notes::default()).unwrap()) }
        level
    }).collect();
    assert_eq!(levels.iter().map(|l| (l.timeout, l.connect_timeout, l.nodelay)).collect::<Vec<_>>(), [(Duration::from_secs(7), Duration::from_secs(2), false), (Duration::from_secs(5), Duration::from_secs(2), false)]);
    let mut after = crate::stream_proxy::Server::default();
    crate::conf::stream_build::apply(levels[0].clone(), &mut after, &[]);
    let before = crate::stream_proxy::Server { timeout: Duration::from_secs(7), connect_timeout: Duration::from_secs(2), nodelay: false, ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..crate::stream_proxy::Server::default() };
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
    assert_eq!(format!("{:?}", { let mut s = crate::stream_proxy::Server::default(); crate::conf::stream_build::apply(StreamLevel::default(), &mut s, &[]); s }), format!("{:?}", crate::stream_proxy::Server::default()));
    let c = build_text("stream { proxy_timeout 5s; proxy_connect_timeout 2s; tcp_nodelay off; server { listen 9000; proxy_timeout 7s; return a; } server { listen 9001; return b; } }").unwrap();
    assert_eq!(c.stream.iter().map(|s| (s.timeout, s.connect_timeout, s.nodelay)).collect::<Vec<_>>(), [(Duration::from_secs(7), Duration::from_secs(2), false), (Duration::from_secs(5), Duration::from_secs(2), false)]);
}

#[test]
fn stream_tls_and_proxy_tls_level_values_are_inherited_by_servers_and_applied_as_before() {
    use crate::conf::stream::StreamLevel;
    let c = build_text("stream { ssl_prefer_server_ciphers on; proxy_ssl_ciphers HIGH; server { listen 9000; return a; } }").unwrap();
    assert_eq!((c.stream[0].prefer, c.stream[0].proxy_ssl_ciphers.as_deref()), (true, Some("HIGH")));
    let mut level = StreamLevel { ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..StreamLevel::default() };
    (level.tls.prefer, level.proxy_tls.ciphers) = (true, Some("HIGH".into()));
    let mut after = crate::stream_proxy::Server::default();
    crate::conf::stream_build::apply(level, &mut after, &[]);
    let before = crate::stream_proxy::Server { prefer: true, proxy_ssl_ciphers: Some("HIGH".into()), ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..crate::stream_proxy::Server::default() };
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
}

#[test]
fn stream_session_timeout_and_shared_session_cache_are_inherited_by_servers_and_applied_as_before() {
    use crate::conf::stream::{StreamLevel, StreamSessionCache};
    let c = build_text("stream { ssl_session_timeout 2m; ssl_session_cache builtin:100 shared:ST:1m; ssl_stapling_verify on; server { listen 9000; return a; } }").unwrap();
    let sessions = &c.stream[0].sessions;
    assert_eq!((sessions.cache, sessions.builtin, sessions.timeout, sessions.zone.is_some()), (true, 100, 120, true));
    assert!(!c.stream[0].stapling.0 && c.stream[0].stapling.1.verify);
    let mut level = StreamLevel { ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..StreamLevel::default() };
    (level.tls.session_timeout, level.tls.session_cache, level.tls.stapling.1.verify) = (120, StreamSessionCache { on: true, builtin: 100, shared: Some(("ST".into(), 1 << 20)) }, true);
    let mut after = crate::stream_proxy::Server::default();
    crate::conf::stream_build::apply(level, &mut after, &[]);
    let mut before = crate::stream_proxy::Server { ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..crate::stream_proxy::Server::default() };
    (before.sessions.cache, before.sessions.builtin, before.sessions.timeout, before.stapling.1.verify) = (true, 100, 120, true);
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
}

#[test]
fn stream_allow_and_limit_conn_are_inherited_by_servers_and_applied_as_before() {
    use crate::conf::stream::StreamLevel;
    let c = build_text("stream { limit_conn_zone $remote_addr zone=c:1m; allow 127.0.0.1; limit_conn c 2; server { listen 9000; return a; } }").unwrap();
    assert_eq!((c.stream[0].access.len(), c.stream[0].conn_limits.len()), (1, 1));
    let block = parse("limit_conn_zone $remote_addr zone=c:1m;", Path::new("t.conf")).unwrap();
    let zones = crate::limit::build_conn_zones(crate::limit::declare_conn_plain_with(&block, 0, crate::limit::Kind::StreamConn, |k| Ok(crate::stream_proxy::template_with(k, &[]).unwrap_or_default()), &mut |_: crate::limit::ZoneLoad| {}).unwrap());
    let args = ["c".to_string(), "2".to_string()];
    let top = StreamLevel { access: vec![(crate::geo::net("127.0.0.1"), true)], conn_limits: vec![crate::limit::ConnPlain { zone: "c".into(), max: 2 }], ..StreamLevel::default() };
    let level = StreamLevel { ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..top.clone() };
    let mut after = crate::stream_proxy::Server::default();
    crate::conf::stream_build::apply(level, &mut after, &zones);
    let before = crate::stream_proxy::Server { access: vec![(crate::geo::net("127.0.0.1"), true)], conn_limits: crate::limit::built_conn(&[crate::limit::conn_plain(&args, &[]).unwrap()], &zones), ret: Some(vec![crate::stream_proxy::Piece::Text("a".into())]), ..crate::stream_proxy::Server::default() };
    assert_eq!(format!("{after:?}"), format!("{before:?}"));
}

#[test]
fn stream_open_log_file_cache_is_built_from_its_plain_value() {
    let args = ["max=3", "inactive=20s", "min_uses=2", "valid=1m"].map(String::from);
    let c = build_text("stream { open_log_file_cache max=3 inactive=20s min_uses=2 valid=1m; server { listen 9000; return 1; } }").unwrap();
    assert_eq!(format!("{:?}", c.stream[0].log_cache), format!("{:?}", log_cache_params(&args).unwrap().map(crate::conf::log_build::log_cache_of)));
    assert!(build_text("stream { open_log_file_cache max=0; }").unwrap_err().contains("\"open_log_file_cache\" must have \"max\" parameter in t.conf:1"));
}

#[test]
fn stream_open_log_file_cache_is_read_plain_and_built_once_for_each_directive() {
    let text = "events { } stream { open_log_file_cache max=3 inactive=20s; server { listen 127.0.0.1:9000; return a; } server { listen 127.0.0.1:9001; return a; } \
        server { listen 127.0.0.1:9002; open_log_file_cache max=3 inactive=20s; return a; } server { listen 127.0.0.1:9003; open_log_file_cache off; return a; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    for analysis in [true, false] {
        let mut notes = Vec::new();
        let read = super::super::read(&main, &std::env::temp_dir(), &crate::host::Os, analysis.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(read.error, Ok(()));
        let plain: Vec<_> = read.stream.iter().map(|r| r.level.open_log_file_cache).collect();
        let params = Some((3, Duration::from_secs(20), 1, Duration::from_secs(60)));
        assert_eq!(plain.iter().map(|p| p.map(|p| p.1)).collect::<Vec<_>>(), [params, params, params, None]);
        assert!(plain[0] == plain[1] && plain[0] != plain[2]);
        let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
        let cache = |i: usize| c.stream[i].log_cache.as_ref().unwrap();
        assert!(Arc::ptr_eq(cache(0), cache(1)) && !Arc::ptr_eq(cache(0), cache(2)) && c.stream[3].log_cache.is_none());
    }
}

#[test]
fn stream_certificates_with_variables_are_read_into_their_own_server() {
    use crate::stream_proxy::Piece::{Text, Var};
    let text = "events { } stream { server { listen 127.0.0.1:9000 ssl; return a; ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key; } server { listen 127.0.0.1:9001; return a; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let dir = std::env::temp_dir();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    let file = |end: &str| vec![Var("ssl_server_name".into()), Text(end.into())];
    let expected = [Some((vec![(file(".crt"), file(".key"))], dir.clone())), None];
    assert_eq!(read.stream.iter().map(|r| r.level.cert_vars.clone()).collect::<Vec<_>>(), expected);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(c.stream.iter().map(|s| s.cert_vars.clone()).collect::<Vec<_>>(), expected);
}

#[test]
fn stream_limit_conn_is_checked_against_zone_names() {
    use crate::conf::stream::stream_conn_plain;
    let strings = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(stream_conn_plain(&[strings(&["c", "2"]), strings(&["d", "3"])]).unwrap(), [crate::limit::ConnPlain { zone: "c".into(), max: 2 }, crate::limit::ConnPlain { zone: "d".into(), max: 3 }]);
    assert_eq!(stream_conn_plain(&[strings(&["c", "1"]), strings(&["c", "2"])]).unwrap_err(), "\"limit_conn\" directive is duplicate");
    assert_eq!(stream_conn_plain(&[strings(&["c", "0"])]).unwrap_err(), "invalid number of connections \"0\"");
    assert_eq!(stream_conn_plain(&[strings(&["c", "70000"])]).unwrap_err(), "connection limit must be less 65536");
    assert!(build_text("stream { limit_conn_zone $remote_addr zone=c:1m; server { listen 9000; limit_conn x 1; return a; } }").unwrap_err().contains("zero size shared memory zone \"x\""));
    let c = build_text("stream { limit_conn_zone $remote_addr zone=c:1m; limit_conn c 1; server { listen 9000; return a; } server { listen 9001; limit_conn c 2; return a; } }").unwrap();
    assert!(Arc::ptr_eq(c.stream[0].conn_limits[0].zone(), c.stream[1].conn_limits[0].zone()));
}

#[test]
fn stream_servers_are_built_from_the_read_plain_servers_and_levels() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("stream-built.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("stream-built.key"), crate::http::tests::KEY).unwrap();
    let text = "events { } stream { map $remote_addr $m { default 1; } limit_conn_zone $remote_addr zone=c:1m; upstream u { server 127.0.0.1:9100; } server { listen 127.0.0.1:9443 ssl; server_name a; ssl_certificate stream-built.crt; ssl_certificate_key stream-built.key; limit_conn c 1; proxy_pass u; } server { listen 127.0.0.1:9443; listen 127.0.0.1:9444 proxy_protocol; server_name b; return $m; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.stream.iter().map(|r| (r.server.listen.len(), r.server.ssl_listen.len(), r.level.tls.certificates.len(), r.level.conn_limits.len(), r.level.pass_name.clone())).collect::<Vec<_>>(), [(1, 1, 1, 1, Some("u".to_string())), (2, 0, 0, 0, None)]);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let addr = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    assert_eq!(c.stream.len(), 2);
    let (a, b) = (&c.stream[0], &c.stream[1]);
    assert_eq!((&a.listen, &a.ssl_listen, &a.proxy_protocol_listen, &a.names), (&vec![addr(9443)], &vec![addr(9443)], &Vec::new(), &vec!["a".to_string()]));
    assert_eq!((&b.listen, &b.ssl_listen, &b.proxy_protocol_listen, &b.names), (&vec![addr(9443), addr(9444)], &vec![addr(9443)], &vec![addr(9444)], &vec!["b".to_string()]));
    assert!(a.tls.is_some() && b.tls.is_none());
    assert_eq!((a.certificates.len(), a.conn_limits.len(), b.conn_limits.len()), (1, 1, 0));
    assert_eq!((a.pass_name.as_deref(), a.group.as_ref().map(|g| g.name.as_str()), b.pass_name.as_deref()), (Some("u"), Some("u"), None));
    assert!(b.ret.is_some() && a.ret.is_none());
    assert!(Arc::ptr_eq(&a.maps, &b.maps) && a.maps.0.iter().map(|m| m.0.as_str()).eq(["m"]));
}

#[test]
fn stream_conn_zones_and_limit_conn_are_read_plain_and_built_once() {
    let text = "events { } stream { limit_conn_zone $remote_addr zone=c:1m; limit_conn_zone $remote_addr zone=d:1m; limit_conn c 1; server { listen 127.0.0.1:9000; return a; } server { listen 127.0.0.1:9001; limit_conn d 2; limit_conn c 3; return a; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.stream_conn_zones.iter().map(|z| z.name.as_str()).collect::<Vec<_>>(), ["c", "d"]);
    let plain = |zone: &str, max: u32| crate::limit::ConnPlain { zone: zone.into(), max };
    assert_eq!(read.stream.iter().map(|r| r.level.conn_limits.clone()).collect::<Vec<_>>(), [vec![plain("c", 1)], vec![plain("d", 2), plain("c", 3)]]);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let (a, b) = (&c.stream[0].conn_limits, &c.stream[1].conn_limits);
    assert_eq!((a.len(), b.len()), (1, 2));
    assert!(Arc::ptr_eq(a[0].zone(), b[1].zone()) && !Arc::ptr_eq(b[0].zone(), b[1].zone()));
}

#[test]
fn stream_certificate_caches_are_read_plain_by_directive_and_built_once() {
    let text = "events { } stream { ssl_certificate_cache max=4 valid=1s; proxy_ssl_certificate_cache max=5; server { listen 127.0.0.1:9000; return a; } server { listen 127.0.0.1:9001; return a; } server { listen 127.0.0.1:9002; ssl_certificate_cache off; proxy_ssl_certificate_cache max=6 inactive=2s; return a; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    let ids: Vec<(usize, usize)> = read.stream.iter().map(|r| (r.level.tls.certificate_cache.unwrap(), r.level.proxy_tls.cache.unwrap())).collect();
    assert_eq!((ids[0], ids[1].0 == ids[2].0), (ids[1], false));
    assert_eq!([ids[0].0, ids[0].1, ids[2].0, ids[2].1].map(|id| read.cert_caches[&id]), [Some([4, 10, 1]), Some([5, 10, 60]), None, Some([6, 2, 60])]);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let (a, b, d) = (&c.stream[0], &c.stream[1], &c.stream[2]);
    assert!(Arc::ptr_eq(a.certificate_cache.as_ref().unwrap(), b.certificate_cache.as_ref().unwrap()) && d.certificate_cache.is_none());
    assert!(Arc::ptr_eq(a.proxy_ssl_cache.as_ref().unwrap(), b.proxy_ssl_cache.as_ref().unwrap()) && !Arc::ptr_eq(a.proxy_ssl_cache.as_ref().unwrap(), d.proxy_ssl_cache.as_ref().unwrap()));
}

#[test]
fn stream_log_formats_and_access_logs_are_read_plain_and_built_once() {
    let dir = std::env::temp_dir().join(format!("twinx-stream-logs-plain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let text = "events { } http { access_log all.log; server { listen 127.0.0.1:8080; } } stream { log_format a $remote_addr; log_format b escape=json x$bytes_sent; access_log all.log a; server { listen 127.0.0.1:9000; return a; } server { listen 127.0.0.1:9001; return a; } \
        server { listen 127.0.0.1:9002; access_log all.log a buffer=4k gzip=2 if=$bytes_sent; access_log v_$bytes_sent.log b; access_log syslog:server=127.0.0.1 a; access_log syslog:server=127.0.0.1 a; return a; } server { listen 127.0.0.1:9003; access_log off; return a; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    use crate::stream_proxy::Piece::{Text, Var};
    let formats = &read.stream_logs.formats;
    assert_eq!((formats.len(), &formats["a"].line, &formats["b"].line), (2, &vec![Var("remote_addr".into())], &vec![Text("x".into()), Var("bytes_sent".into())]));
    assert!(matches!((&formats["a"].escape, &formats["b"].escape), (Escape::Default, Escape::Json)));
    assert_eq!(read.stream.iter().map(|r| r.level.access_log.clone()).collect::<Vec<_>>(), [vec![0], vec![0], vec![1, 2, 3, 4], vec![]]);
    assert_eq!(read.stream_logs.access.iter().map(|l| (l.format.as_str(), l.gzip, l.condition.clone())).collect::<Vec<_>>(), [("a", None, None), ("a", Some(2), Some(vec![Var("bytes_sent".into())])), ("b", None, None), ("a", None, None), ("a", None, None)]);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let [a, b, own, off] = [0, 1, 2, 3].map(|i| &c.stream[i].logs);
    assert_eq!((a.len(), b.len(), own.len(), off.len()), (1, 1, 4, 0));
    assert!(Arc::ptr_eq(&a[0], &b[0]) && !Arc::ptr_eq(&a[0], &own[0]));
    assert!([&own[0], &own[2], &own[3]].iter().all(|l| Arc::ptr_eq(&l.format, &a[0].format)) && !Arc::ptr_eq(&own[1].format, &a[0].format));
    let target = |l: &crate::stream_proxy::AccessLog| match &l.target { crate::stream_proxy::Target::File(f) => Some(f.clone()), crate::stream_proxy::Target::Path(_) => None };
    let file = |l: &crate::stream_proxy::AccessLog| target(l).unwrap();
    let crate::log::Target::File(http) = &c.servers[0].level.access_log[0].target else { panic!("a literal path is a file") };
    assert!(Arc::ptr_eq(&file(&a[0]), &file(&own[0])) && Arc::ptr_eq(&file(&a[0]), http));
    assert!(!Arc::ptr_eq(&file(&own[2]), &file(&own[3])) && target(&own[1]).is_none());
    assert!([&a[0], &own[0], &own[2], &own[3]].iter().all(|l| file(l).file.get().is_some()));
    assert!(Arc::ptr_eq(a[0].buffer.as_ref().unwrap(), own[0].buffer.as_ref().unwrap()));
    let _ = std::fs::remove_dir_all(&dir);
    let clash = "http { access_log all.log combined buffer=4k; server { listen 127.0.0.1:8080; } } stream { log_format a $remote_addr; access_log all.log a buffer=8k; }";
    assert!(build_text(clash).unwrap_err().contains("access_log \"all.log\" already defined with conflicting parameters in t.conf:1"));
}

#[test]
fn stream_maps_are_read_plain_and_built_once_for_every_server() {
    let dir = std::env::temp_dir().join(format!("twinx-stream-maps-plain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let country = dir.join("country.dat");
    std::fs::write(&country, [0; 12]).unwrap();
    let text = format!("events {{ }} stream {{ map $remote_addr $M {{ default a; }} geo $g {{ default b; }} split_clients $connection $s {{ * c; }} geoip_country {}; limit_conn_zone $m zone=z:1m; log_format f $g; \
        server {{ listen 127.0.0.1:9000; limit_conn z 1; access_log v.log f if=$s; return $m; }} server {{ listen 127.0.0.1:9001; set $v $m; proxy_pass $g:80; }} server {{ listen 127.0.0.1:9002 udp; return $geoip_country_code; }} }}", country.display());
    let main = parse(&text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    let crate::stream_proxy::Maps(maps, geos, splits, geoip) = &read.stream_maps;
    let var = |n: &str| vec![crate::stream_proxy::Piece::Var(n.into())];
    assert_eq!(maps.iter().map(|m| (m.0.as_str(), m.1.source.clone())).collect::<Vec<_>>(), [("m", var("remote_addr"))]);
    assert_eq!((geos.len(), geos[0].0.as_str(), splits.len(), splits[0].0.as_str()), (1, "g", 1, "s"));
    let opened: &Option<crate::geoip::Conf> = geoip;
    assert!(opened.is_some());
    assert_eq!(read.stream.len(), 3);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let shared = &c.stream[0].maps;
    assert_eq!((c.stream.len(), Arc::strong_count(shared)), (3, 3));
    assert!(c.stream.iter().all(|s| Arc::ptr_eq(&s.maps, shared)));
    assert_eq!((shared.0[0].0.as_str(), shared.1[0].0.as_str(), shared.2[0].0.as_str(), shared.3.is_some()), ("m", "g", "s", true));
    assert_eq!((&c.stream[0].ret, &c.stream[0].conn_limits[0].zone().name.as_str(), &c.stream[0].logs[0].condition), (&Some(var("m")), &"z", &Some(var("s"))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_stream_level_error_comes_before_a_geoip_error_and_keeps_no_maps() {
    let text = "events { } stream { geoip_country /nonexistent/GeoIP.dat; map 0 $m { default a; }\nproxy_timeout x; server { listen 127.0.0.1:9000; return $m; } }";
    let failed = |text: &str| {
        let main = parse(text, Path::new("t.conf")).unwrap();
        let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
        assert!(read.stream.is_empty() && read.stream_maps.0.is_empty() && read.stream_maps.3.is_none());
        read.error.unwrap_err()
    };
    assert!(failed(text).ends_with("in t.conf:2"));
    assert_eq!(failed(&text.replace("proxy_timeout x;", "")), "GeoIP_open(\"/nonexistent/GeoIP.dat\") failed in t.conf:1");
}

#[test]
fn a_consistent_hash_whose_points_do_not_fit_into_memory_is_refused_without_a_zone() {
    let conf = |zone: &str| format!("http {{ upstream u {{ {zone} hash $uri consistent; server 127.0.0.1:1 weight=100000000000000; }} server {{ location / {{ proxy_pass http://u; }} }} }}");
    let stream = |zone: &str| format!("stream {{ upstream u {{ {zone} hash $remote_addr consistent; server 127.0.0.1:1 weight=100000000000000; }} server {{ listen 127.0.0.1:9000; proxy_pass u; }} }}");
    for (refused, accepted) in [(conf(""), conf("zone huge_http 1m;")), (stream(""), stream("zone huge_stream 1m;"))] {
        assert_eq!(build_text(&refused).map(drop), Err("malloc(256000000000000008) failed (12: Cannot allocate memory)".into()));
        assert_eq!(build_text(&accepted).map(drop), Ok(()));
    }
}

#[test]
fn geo_duplicates_and_deletes_warn_in_http_and_stream() {
    let text = "http { geo $a { default x;\ndefault y; } server { listen 127.0.0.1:8080; } }\nstream { geo $b { delete 10.0.0.0/24;\n10.0.0.1/8 z; } geo $c { ranges;\ndelete 10.0.0.0-10.0.0.1; } server { listen 127.0.0.1:9000; return x; } }";
    assert_eq!(build_text(text).unwrap().warnings, [
        "duplicate network \"default\", value: \"y\", old value: \"x\" in t.conf:2",
        "duplicate network \"default\", value: \"y\", old value: \"x\" in t.conf:2",
        "no network \"10.0.0.0/24\" to delete in t.conf:3",
        "low address bits of 10.0.0.1/8 are meaningless in t.conf:4",
        "no address range \"10.0.0.0-10.0.0.1\" to delete in t.conf:5",
    ]);
}

#[test]
fn stream_listen_without_a_port_gets_port_zero() {
    let c = build_text("stream { server { listen 127.0.0.1; listen [::1]; return 1; } server { listen *; listen 127.0.0.2 udp; return 1; } }").unwrap();
    let ports = |s: &Arc<crate::stream_proxy::Server>| s.listen.iter().chain(&s.udp_listen).map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(c.stream.iter().map(ports).collect::<Vec<_>>(), [vec!["127.0.0.1:0", "[::1]:0"], vec!["0.0.0.0:0", "127.0.0.2:0"]]);
}

#[test]
fn stream_trusted_certificate_and_crl_load_without_verify_from_1_27() {
    use twinx_engine::nginx_version::{with, NginxVersion};
    let text = |extra: &str| format!("stream {{ server {{ listen 127.0.0.1:9000 ssl; return 1; ssl_reject_handshake on; {extra} }} }}");
    for extra in ["ssl_trusted_certificate nosuch.crt;", "ssl_crl nosuch.pem;"] {
        assert!(with(NginxVersion::find("1.26").ok(), || build_text(&text(extra))).is_ok(), "{extra}");
        assert!(with(NginxVersion::find("1.27").ok(), || build_text(&text(extra))).is_err(), "{extra}");
    }
}

#[test]
fn stream_script_variable_refusals_are_nginx_texts_with_the_place() {
    let refused = |v: &str| build_text(&format!("stream {{ server {{ listen 9000;\nreturn \"{v}\"; }} }}")).unwrap_err();
    assert_eq!(refused("${remote_addr"), "the closing bracket in \"remote_addr\" variable is missing in t.conf:2");
    assert_eq!(refused("${remote_addr-x}"), "the closing bracket in \"remote_addr\" variable is missing in t.conf:2");
    assert_eq!(refused("a${}"), "invalid variable name in t.conf:2");
    assert_eq!(refused("a${"), "invalid variable name in t.conf:2");
    assert_eq!(refused("a$"), "invalid variable name in t.conf:2");
    assert_eq!(refused("$-"), "invalid variable name in t.conf:2");
    assert_eq!(build_text("stream { server { listen 9000;\nreturn \"$nosuch\";\nset $v \"${x\"; } }").unwrap_err(), "the closing bracket in \"x\" variable is missing in t.conf:3");
}
