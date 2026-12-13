use super::*;

#[test]
fn listen_backlog() {
    let c = build_text("events {} http { server { listen 127.0.0.1:8080 backlog=1024; } server { listen 127.0.0.1:8081; } }").unwrap();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(c.servers[0].backlogs, vec![(addr, 1024)]);
    assert!(c.servers[1].backlogs.is_empty());
    let c = build_text("events {} http { server { listen 127.0.0.1:8080 sndbuf=32k; listen 127.0.0.1:8082 rcvbuf=8k sndbuf=1m; } server { listen 127.0.0.1:8081; } }").unwrap();
    assert_eq!(c.servers[0].buffers, vec![(addr, [None, Some(32768)]), ("127.0.0.1:8082".parse().unwrap(), [Some(8192), Some(1 << 20)])]);
    assert!(c.servers[1].buffers.is_empty());
    for bad in ["x", "0"] {
        let e = build_text(&format!("events {{}} http {{ server {{ listen 127.0.0.1:8080 backlog={bad}; }} }}")).unwrap_err();
        assert!(e.starts_with(&format!("invalid backlog \"{bad}\" in ")), "{e}");
    }
}

#[test]
fn listen_sockopts() {
    let c = build_text("events {} http { server { listen 127.0.0.1:8080 so_keepalive=30s:10s:3 deferred; listen 127.0.0.1:8081 fastopen=16 so_keepalive=off; listen 127.0.0.1:8082 so_keepalive=on; listen 127.0.0.1:8083; } }").unwrap();
    let opts = |keepalive, deferred, fastopen| SockOpts { keepalive, deferred, fastopen, multipath: false };
    assert_eq!(c.servers[0].sockopts, vec![
        ("127.0.0.1:8080".parse().unwrap(), opts(Some((true, [30, 10, 3])), true, None)),
        ("127.0.0.1:8081".parse().unwrap(), opts(Some((false, [0; 3])), false, Some(16))),
        ("127.0.0.1:8082".parse().unwrap(), opts(Some((true, [0; 3])), false, None)),
    ]);
    let e = build_text("events {} http { server { listen 127.0.0.1:8080 fastopen=x; } }").unwrap_err();
    assert!(e.starts_with("invalid fastopen \"fastopen=x\" in "), "{e}");
}

#[test]
fn listen_so_keepalive_twice() {
    let c = build_text("events {} http { server { listen 127.0.0.1:8080 so_keepalive=30s so_keepalive=on; listen 127.0.0.1:8081 so_keepalive=30s:10s:3 so_keepalive=::5; } }").unwrap();
    let opts = |keepalive| SockOpts { keepalive: Some(keepalive), deferred: false, fastopen: None, multipath: false };
    assert_eq!(c.servers[0].sockopts, vec![
        ("127.0.0.1:8080".parse().unwrap(), opts((true, [30, 0, 0]))),
        ("127.0.0.1:8081".parse().unwrap(), opts((true, [30, 10, 5]))),
    ]);
}

#[test]
fn listen_ipv6only() {
    let c = build_text("events {} http { server { listen [::]:8080 ipv6only=off; listen [::]:8081 ipv6only=on; listen [::]:8082; } }").unwrap();
    assert_eq!(c.servers[0].ipv6only_off, vec!["[::]:8080".parse::<SocketAddr>().unwrap()]);
    for (bad, e) in [("ox", "invalid ipv6only flags \"ox\" in "), ("x", "invalid parameter \"ipv6only=x\" in ")] {
        assert!(build_text(&format!("events {{}} http {{ server {{ listen [::]:8080 ipv6only={bad}; }} }}")).unwrap_err().starts_with(e));
    }
}

#[test]
fn listen_http2() {
    let c = build_text("events {} http { server { listen 127.0.0.1:8080 http2; } server { listen 127.0.0.1:8081; http2 on; } server { listen 127.0.0.1:8082; } }").unwrap();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(c.servers[0].http2, [addr]);
    assert!(!c.servers[0].level.http2);
    assert!(c.servers[1].http2.is_empty() && c.servers[1].level.http2);
    assert!(c.servers[2].http2.is_empty() && !c.servers[2].level.http2);
}

#[test]
fn resolves_names_ipv4_first() {
    assert_eq!(addresses(&crate::host::Os, "127.0.0.2", 81), ["127.0.0.2:81".parse().unwrap()]);
    assert_eq!(addresses(&crate::host::Os, "::1", 81), ["[::1]:81".parse().unwrap()]);
    let local = addresses(&crate::host::Os, "localhost", 82);
    assert!(local.contains(&"127.0.0.1:82".parse().unwrap()));
    assert!(local.windows(2).all(|w| w[0].is_ipv4() || w[1].is_ipv6()));
    assert_eq!(addresses(&crate::host::Os, "a\0b", 80), []);
    assert_eq!(addresses(&crate::host::Os, "no-such-host.invalid", 80), []);
}

#[test]
fn listen_port_ranges() {
    let addrs = |a: &str| listen_ports(&crate::host::Os, a, false).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    assert_eq!(addrs("127.0.0.1:81-83").unwrap(), ["127.0.0.1:81", "127.0.0.1:82", "127.0.0.1:83"]);
    assert_eq!(addrs("[::1]:81-82").unwrap(), ["[::1]:81", "[::1]:82"]);
    assert_eq!(addrs("81-81").unwrap(), ["0.0.0.0:81"]);
    assert_eq!(addrs("[::1]:81").unwrap(), ["[::1]:81"]);
    assert_eq!(addrs("127.0.0.1:0-1").unwrap_err(), "invalid port in \"127.0.0.1:0-1\" of the \"listen\" directive");
    assert_eq!(addrs("127.0.0.1:82-81").unwrap_err(), "invalid port range in \"127.0.0.1:82-81\" of the \"listen\" directive");
}

#[test]
fn listen_forms() {
    assert_eq!(listen(&crate::host::Os, "8080").unwrap(), "0.0.0.0:8080".parse().unwrap());
    assert_eq!(listen(&crate::host::Os, "127.0.0.1").unwrap(), "127.0.0.1:80".parse().unwrap());
}

#[test]
fn listen_quic_is_a_socket_of_its_own() {
    let (built, notes) = analyzed("http {\nserver {\nlisten 8443;\nlisten 8443 quic;\nserver_name a;\n}\n}\n");
    assert!(notes.is_empty());
    assert_eq!(built.unwrap().servers[0].sockets, [("0.0.0.0:8443".parse().unwrap(), false), ("0.0.0.0:8443".parse().unwrap(), true)]);
    assert_eq!(build_text("http { server { listen 8443 quic; } }").unwrap().servers[0].sockets, [("0.0.0.0:8443".parse().unwrap(), true)]);
}

#[test]
fn listen_setfib_is_refused_as_nginx_on_linux_does() {
    let want = "invalid parameter \"setfib=1\" in t.conf:1";
    assert_eq!(build_text("http { server { listen 8080 setfib=1; } }").unwrap_err(), want);
    assert_eq!(analyzed("http { server { listen 8080 setfib=1; } }").0.unwrap_err(), want);
    let c = build_text("http { server { listen 8080 accept_filter=dataready; } }").unwrap();
    assert_eq!(c.ignored, ["accept filters \"accept_filter=dataready\" are not supported on this platform, ignored in t.conf:1"]);
}

#[test]
fn unix_sockets_are_listened_on_and_passed_to() {
    use crate::stream_proxy::Piece;
    let c = build_text("stream { set_real_ip_from unix:; server { listen unix:/tmp/a.sock proxy_protocol; listen 127.0.0.1:9000; return \"$remote_addr:${proxy_protocol_addr}\"; } server { listen 127.0.0.1:9001; proxy_pass unix:/tmp/b.sock; } } http { server { listen unix:/tmp/c.sock proxy_protocol; set_real_ip_from unix:; } }").unwrap();
    let (a, b, h) = (crate::unix::addr(Path::new("/tmp/a.sock")), crate::unix::addr(Path::new("/tmp/b.sock")), crate::unix::addr(Path::new("/tmp/c.sock")));
    let s = &c.stream[0];
    assert_eq!((s.listen.clone(), s.proxy_protocol_listen.clone()), (vec![a, "127.0.0.1:9000".parse().unwrap()], vec![a]));
    assert_eq!(s.ret.as_deref().unwrap(), [Piece::Var("remote_addr".into()), Piece::Text(":".into()), Piece::Var("proxy_protocol_addr".into())]);
    assert!(s.real_ip_from.iter().any(|n| n.holds(crate::geo::mapped(crate::unix::PEER.ip()))));
    assert_eq!(c.stream[1].pass, Some(b));
    assert_eq!((c.servers[0].listen.clone(), c.servers[0].proxy_protocol.clone()), (vec![h], vec![h]));
    assert!(c.servers[0].level.real_ip_from.iter().any(|n| n.holds(crate::geo::mapped(crate::unix::PEER.ip()))));
    assert_eq!(build_text("stream { server { listen unix:/tmp/d.sock; listen unix:/tmp/d.sock; return x; } }").unwrap_err(), "duplicate \"unix:/tmp/d.sock\" address and port pair in t.conf:1");
    assert_eq!(build_text("http { server { listen unix:/tmp/d.sock; listen unix:/tmp/d.sock; } }").unwrap_err(), "a duplicate listen unix:/tmp/d.sock in t.conf:1");
}

#[test]
fn listen_star_is_any_address() {
    let addrs = |a: &str| listen_ports(&crate::host::Os, a, false).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    assert_eq!(addrs("*:8080").unwrap(), ["0.0.0.0:8080"]);
    assert_eq!(addrs("*").unwrap(), ["0.0.0.0:80"]);
    assert_eq!(addrs("*:81-82").unwrap(), ["0.0.0.0:81", "0.0.0.0:82"]);
    assert_eq!(addrs("*:0").unwrap_err(), "invalid port in \"*:0\" of the \"listen\" directive");
    assert_eq!(addrs("*:x").unwrap_err(), "invalid port in \"*:x\" of the \"listen\" directive");
    assert_eq!(addrs("*x:80").unwrap_err(), "host not found in \"*x:80\" of the \"listen\" directive");
    let c = build_text("http { server { listen *:8080; } server { listen 8080; server_name b; } }").unwrap();
    assert_eq!(c.servers[0].listen, c.servers[1].listen);
}

#[test]
fn listens_on_one_address_that_redefine_protocol_options_are_warned() {
    let warned = |at: u32, addr: &str| format!("protocol options redefined for {addr} in t.conf:{at}");
    let deprecated = "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in t.conf:3".to_string();
    for (text, warnings) in [
        ("http { server {\nlisten 127.0.0.1:8080 proxy_protocol; server_name a; }\nserver { listen 127.0.0.1:8080; server_name b; }\nserver { listen 127.0.0.1:8080 proxy_protocol; server_name c; } }", vec![warned(4, "127.0.0.1:8080")]),
        ("http { server {\nlisten 127.0.0.1:8080 proxy_protocol; server_name a; }\nserver { listen 127.0.0.1:8080 backlog=10; server_name b; } }", vec![warned(3, "127.0.0.1:8080")]),
        ("http { server {\nlisten 127.0.0.1:8080 backlog=10; server_name a; }\nserver { listen 127.0.0.1:8080 http2; server_name b; } }", vec![deprecated, warned(3, "127.0.0.1:8080")]),
        ("http { server {\nlisten 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080 proxy_protocol; server_name b; }\nserver { listen 127.0.0.1:8080 proxy_protocol; server_name c; } }", vec![warned(4, "127.0.0.1:8080")]),
        ("http { server {\nlisten 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080 proxy_protocol; server_name b; } }", vec![]),
        ("http { server {\nlisten 127.0.0.1:8080 proxy_protocol; server_name a; }\nserver { listen 127.0.0.1:8080; server_name b; } }", vec![]),
        ("http { server {\nlisten 127.0.0.1:8080 proxy_protocol; server_name a; }\nserver { listen 127.0.0.1:8081; server_name b; } }", vec![]),
        ("stream { server {\nlisten 127.0.0.1:9000 proxy_protocol; server_name a; return 1; }\nserver { listen 127.0.0.1:9000 backlog=10; server_name b; return 1; } }", vec![warned(3, "127.0.0.1:9000")]),
        ("stream { server {\nlisten 127.0.0.1:9000 proxy_protocol; server_name a; return 1; }\nserver { listen 127.0.0.1:9000; server_name b; return 1; }\nserver { listen 127.0.0.1:9000 proxy_protocol; server_name c; return 1; } }", vec![warned(4, "127.0.0.1:9000")]),
        ("stream { server {\nlisten 127.0.0.1:9000 proxy_protocol; server_name a; return 1; }\nserver { listen 127.0.0.1:9000 udp; server_name b; return 1; } }", vec![]),
        ("stream { server {\nlisten 127.0.0.1:9000 backlog=10; server_name a; return 1; }\nserver { listen 127.0.0.1:9000 proxy_protocol; server_name b; return 1; } }", vec![warned(3, "127.0.0.1:9000")]),
    ] {
        assert_eq!(build_text(text).unwrap().warnings, warnings, "{text}");
    }
    let refused = refuse_text("stream { server {\nlisten 127.0.0.1:9000 proxy_protocol; listen 127.0.0.1:9001 default_server; server_name a; return 1; }\nserver { listen 127.0.0.1:9000 backlog=10; listen 127.0.0.1:9001 default_server; server_name b; return 1; } }");
    assert_eq!(refused, Refused { error: "a duplicate default server for 127.0.0.1:9001 in t.conf:3".into(), warnings: vec![warned(3, "127.0.0.1:9000")] });
    let port = if crate::host::Host::root(&crate::host::Os) { 80 } else { 8000 };
    let text = format!("http {{ server {{\nlisten {port} proxy_protocol; server_name a; }}\nserver {{ server_name b; }}\nserver {{ listen {port} proxy_protocol; server_name c; }} }}");
    assert_eq!(build_text(&text).unwrap().warnings, [warned(4, &format!("0.0.0.0:{port}"))]);
    let text = format!("http {{ server {{\nlisten {port} proxy_protocol; server_name a; }}\nserver {{ listen {port} proxy_protocol http2; server_name b; }}\nserver {{ server_name c;\n}} }}");
    let deprecated = "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in t.conf:3".to_string();
    assert_eq!(build_text(&text).unwrap().warnings, [deprecated, warned(5, &format!("0.0.0.0:{port}"))]);
}

#[test]
fn a_server_without_listen_takes_port_80_as_root_and_8000_otherwise() {
    let port = if crate::host::Host::root(&crate::host::Os) { 80 } else { 8000 };
    let c = build_text("events {} http { server { return 200; } }").unwrap();
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    assert_eq!(c.servers[0].sockets, vec![(addr, false)]);
    assert_eq!(c.servers[0].listen, vec![addr]);
}
