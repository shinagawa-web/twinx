use super::*;

#[test]
fn ssl_buffer_size_0_is_refused_in_a_server_that_does_tls() {
    let tls = |size: &str| build_text(&format!("events {{ }} http {{ ssl_buffer_size {size}; server {{ listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }} }}"));
    assert_eq!(tls("0").unwrap_err(), "\"ssl_buffer_size\" 0 is not implemented by twinx in t.conf:1");
    assert_eq!(tls("1").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(1));
    assert_eq!(tls("26").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(26));
    assert_eq!(tls("27").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(27));
    assert!(tls("1k").is_ok());
    assert!(build_text("events { } http { ssl_buffer_size 0; server { listen 127.0.0.1:8080; } }").is_ok());
}

#[test]
fn ssl_buffer_size_0_is_refused_in_a_server_without_a_certificate_on_a_tls_address() {
    let sni = |listen: &str, size: &str| build_text(&format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443 ssl; ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key; }} server {{ listen {listen}; server_name sni; ssl_buffer_size {size}; }} }}"));
    assert_eq!(sni("127.0.0.1:8443", "0").unwrap_err(), "\"ssl_buffer_size\" 0 is not implemented by twinx in t.conf:1");
    assert_eq!(sni("127.0.0.1:8443 ssl", "1").unwrap().servers[1].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(1));
    assert_eq!(sni("127.0.0.1:8443 ssl", "27").unwrap().servers[1].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(27));
    assert!(sni("127.0.0.1:8080", "0").is_ok());
}

#[test]
fn ssl_buffer_size_0_is_accepted_with_an_inherited_certificate_in_a_server_without_tls() {
    let inherited = |listen: &str, size: &str| build_text(&format!("events {{ }} http {{ ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key; server {{ listen {listen}; ssl_buffer_size {size}; }} }}"));
    assert_eq!(inherited("127.0.0.1:8080", "0").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(0));
    assert_eq!(inherited("127.0.0.1:8443 ssl", "0").unwrap_err(), "\"ssl_buffer_size\" 0 is not implemented by twinx in t.conf:1");
    assert_eq!(inherited("127.0.0.1:8443 ssl", "16").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(16));
}

#[test]
fn shared_session_caches() {
    let c = build_text("http { server { ssl_session_cache builtin shared:SSL:1m; } server { ssl_session_cache builtin; } server { ssl_session_cache none; } }").unwrap();
    assert_eq!(c.servers.iter().map(|s| s.level.ssl_sessions.zone.is_some()).collect::<Vec<_>>(), [true, false, false]);
}

#[test]
fn ssl_refused() {
    let refused = |text: &str| build_text(&format!("http {{ {text} }}")).unwrap_err();
    let pair = "ssl_certificate c.crt; ssl_certificate_key c.key;";
    assert_eq!(refused("server { listen 127.0.0.1:8080; ssl_certificate c.crt; }"), "no \"ssl_certificate_key\" is defined for certificate \"c.crt\"");
    assert_eq!(refused(&format!("server {{ {pair} ssl_certificate d.crt; }}")), "no \"ssl_certificate_key\" is defined for certificate \"d.crt\"");
    assert_eq!(refused(&format!("server {{ {pair} ssl_verify_client optional; }}")), "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client");
    assert_eq!(refused("server { ssl_reject_handshake on; ssl_verify_client optional_no_ca; ssl_ocsp on; }"), "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"");
    assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
    assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }\nserver { listen 127.0.0.1:8443; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
    assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }\nserver { listen 127.0.0.1:8443 default_server; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
    assert!(build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; } server { listen 127.0.0.1:8443; ssl_reject_handshake on; } }").is_ok());
    assert_eq!(refused("ssl_session_cache shared:S:1k;"), "session cache \"shared:S:1k\" is too small in t.conf:1");
    assert_eq!(refused("ssl_session_cache shared:S:1x;"), "invalid session cache \"shared:S:1x\" in t.conf:1");
    assert_eq!(refused("ssl_session_cache builtin:1k;"), "invalid session cache \"builtin:1k\" in t.conf:1");
    assert_eq!(refused("ssl_session_cache builtin:;"), "invalid session cache \"builtin:\" in t.conf:1");
    assert!(build_text("http { ssl_session_cache builtin:1000; }").is_ok());
    let builtin = |conf: &str| build_text(&format!("http {{ server {{ {conf} }} }}")).unwrap().servers[0].level.ssl_sessions.builtin;
    assert_eq!(builtin("ssl_session_cache builtin:1000;"), 1000);
    assert_eq!(builtin("ssl_session_cache builtin;"), 20480);
    assert_eq!(builtin("ssl_session_cache builtin:1 builtin;"), 20480);
    assert_eq!(builtin("ssl_session_cache builtin builtin:7;"), 7);
    assert_eq!(builtin("ssl_session_cache shared:B:1m builtin:7;"), 7);
    assert_eq!(refused("ssl_session_cache shared:S:1m; server { ssl_session_cache builtin shared:S:2m; }"), "the size 2097152 of shared memory zone \"S\" conflicts with already declared size 1048576 in t.conf:1");
    assert!(build_text("http { ssl_session_cache shared:S:1m; server { ssl_session_cache shared:S:1m; } }").is_ok());
}

#[test]
fn grpc_ssl_ciphers_set_the_suites_offered_to_the_backend() {
    let c = build_text("http { server { listen 127.0.0.1:8080; grpc_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; location / { grpc_pass grpcs://127.0.0.1:8081; } location /p/ { proxy_pass https://127.0.0.1:8081; } } }").unwrap();
    let suites = |l: &Level, grpc: bool| { let ssl = if grpc { &l.grpc_ssl } else { &l.proxy_ssl }; ssl.client().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).collect::<Vec<_>>() };
    let (g, p) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!(suites(g, true).last(), Some(&rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    assert_eq!(suites(g, true).iter().filter(|s| !format!("{s:?}").starts_with("TLS13")).count(), 1);
    assert!(suites(p, false).len() > suites(g, true).len());
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_ciphers NOPE; } } }").unwrap_err();
    assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_ciphers HIGH:@SECLEVEL=0; } } }").unwrap_err();
    assert!(e.contains("\"grpc_ssl_ciphers\" value"), "{e}");
    assert!(build_text("http { server { listen 127.0.0.1:8080; location / { grpc_ssl_ciphers NOPE; } } }").is_ok());
}

#[test]
fn uwsgi_ssl_ciphers_set_the_suites_offered_to_the_backend() {
    let c = build_text("http { server { listen 127.0.0.1:8080; uwsgi_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; location / { uwsgi_pass suwsgi://127.0.0.1:8081; } location /p/ { proxy_pass https://127.0.0.1:8081; } } }").unwrap();
    let suites = |ssl: &SslTo| ssl.client().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect::<Vec<_>>();
    let (u, p) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!(suites(&u.uwsgi_ssl), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
    assert!(suites(&p.proxy_ssl).len() > 1);
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { uwsgi_pass suwsgi://127.0.0.1:8081; uwsgi_ssl_ciphers HIGH:@SECLEVEL=0; } } }").unwrap_err();
    assert!(e.contains("\"uwsgi_ssl_ciphers\" value"), "{e}");
}

#[test]
fn grpc_ssl_settings_are_apart_from_proxy_ssl() {
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_verify on; } } }").unwrap_err();
    assert!(e.contains("no grpc_ssl_trusted_certificate for grpc_ssl_verify"), "{e}");
    assert!(build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; grpc_ssl_verify on; } } }").is_ok());
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_ssl_verify_depth x; } } }").unwrap_err();
    assert!(e.contains("invalid value \"x\" in \"grpc_ssl_verify_depth\" directive"), "{e}");
    let c = build_text("http { grpc_ssl_name $host; grpc_ssl_server_name on; server { listen 127.0.0.1:8080; grpc_ssl_certificate $arg_c.crt; grpc_ssl_certificate_key k.key; location / { } } }").unwrap();
    let l = &c.servers[0].level;
    assert!(l.grpc_ssl.name.is_some() && l.grpc_ssl.server_name && l.grpc_ssl.certificate_vars.is_some());
    assert!(l.proxy_ssl.name.is_none() && !l.proxy_ssl.server_name && l.proxy_ssl.certificate_vars.is_none());
    assert_eq!(ssl_to("grpc_ssl_crl"), Some((1, "crl")));
    assert_eq!(ssl_to("proxy_ssl_protocols"), Some((0, "protocols")));
    assert_eq!(ssl_to("uwsgi_ssl_conf_command"), Some((2, "conf_command")));
    assert_eq!(ssl_to("grpc_ssl_ciphers"), Some((1, "ciphers")));
}

#[test]
fn upstream_ssl_conf_commands_are_kept_per_module_and_replaced_as_a_whole() {
    let c = build_text("http { proxy_ssl_conf_command Options -SessionTicket; uwsgi_ssl_conf_command Certificate c.crt; server { listen 127.0.0.1:8080; \
        location / { proxy_ssl_conf_command PrivateKey k.key; } location /u { } } }").unwrap();
    let (own, inherited) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    assert_eq!(own.proxy_ssl.conf_commands.len(), 1);
    assert!(own.proxy_ssl.conf_commands[0].0 == "PrivateKey" && own.proxy_ssl.conf_commands[0].1.ends_with("/k.key"));
    assert_eq!(inherited.proxy_ssl.conf_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
    assert!(inherited.uwsgi_ssl.conf_commands[0].1.ends_with("/c.crt") && inherited.grpc_ssl.conf_commands.is_empty());
}

#[test]
fn upstream_ssl_conf_commands_are_carried_out_or_refused() {
    let proxied = |commands: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ proxy_pass https://127.0.0.1:8443; {commands} }} }} }}"));
    for ok in ["proxy_ssl_conf_command Groups X25519;", "proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384; proxy_ssl_conf_command CipherString ECDHE-RSA-AES128-GCM-SHA256;",
        "proxy_ssl_conf_command MinProtocol TLSv1.3; proxy_ssl_conf_command Options -SessionTicket;", "proxy_ssl_conf_command Protocol -TLSv1.3;"] {
        assert!(proxied(ok).is_ok(), "{ok}");
    }
    assert_eq!(proxied("proxy_ssl_conf_command Curves nothing;").unwrap_err(), "SSL_CONF_cmd(\"Curves\", \"nothing\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=Curves, value=nothing)");
    assert_eq!(proxied("proxy_ssl_conf_command VerifyMode Peer;").unwrap_err(), "\"VerifyMode\" in \"proxy_ssl_conf_command\" is not implemented by twinx");
    assert!(proxied("grpc_ssl_conf_command VerifyMode Peer;").is_ok());
    let grpc = "http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8443; grpc_ssl_conf_command SignatureAlgorithms RSA+SHA256; } } }";
    assert_eq!(build_text(grpc).unwrap_err(), "\"SignatureAlgorithms\" in \"grpc_ssl_conf_command\" is not implemented by twinx");
    let stream = |commands: &str| build_text(&format!("stream {{ server {{ listen 127.0.0.1:8080; proxy_pass 127.0.0.1:8443; proxy_ssl on; {commands} }} }}"));
    assert!(stream("proxy_ssl_conf_command Groups X25519; proxy_ssl_conf_command MaxProtocol TLSv1.2;").is_ok());
    assert!(stream("proxy_ssl_conf_command NumTickets 1;").unwrap_err().starts_with("\"NumTickets\" in \"proxy_ssl_conf_command\" is not implemented by twinx"));
}

#[test]
fn proxy_ssl_verify() {
    let e = build_text("http { proxy_ssl_verify on; server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; } } }").unwrap_err();
    assert!(e.contains("no proxy_ssl_trusted_certificate for proxy_ssl_verify"), "{e}");
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_ssl_verify_depth x; } } }").unwrap_err();
    assert!(e.contains("invalid value \"x\" in \"proxy_ssl_verify_depth\" directive"), "{e}");
    let c = build_text("http { proxy_ssl_verify on; proxy_ssl_name $host; server { listen 127.0.0.1:8080; location / { proxy_ssl_verify_depth 2; } } }").unwrap();
    assert!(c.servers[0].level.proxy_ssl.verify && c.servers[0].level.proxy_ssl.name.is_some());
}

#[test]
fn ssl_certificates_of_a_level_replace_those_inherited() {
    let c = build_text("http { ssl_certificate_compression on; ssl_certificate a$ssl_server_name.crt; ssl_certificate_key a$ssl_server_name.key; server { listen 127.0.0.1:8080; ssl_certificate b$ssl_server_name.crt; ssl_certificate_key b$ssl_server_name.key; ssl_certificate c$ssl_server_name.crt; ssl_certificate_key c$ssl_server_name.key; ssl_certificate_compression off; } server { listen 127.0.0.1:8081; } }").unwrap();
    let names = |files: &[PathBuf]| files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
    let (own, inherited) = (&c.servers[0].level, &c.servers[1].level);
    assert_eq!((names(&own.ssl_certificate), names(&own.ssl_certificate_key)), (vec!["b$ssl_server_name.crt".to_string(), "c$ssl_server_name.crt".into()], vec!["b$ssl_server_name.key".to_string(), "c$ssl_server_name.key".into()]));
    assert_eq!(names(&inherited.ssl_certificate), ["a$ssl_server_name.crt"]);
    assert_eq!((own.ssl_certificate_compression, inherited.ssl_certificate_compression), (false, true));
    assert!(c.servers.iter().all(|s| s.tls.is_some()));
}

#[test]
fn proxy_ssl_certificate_cache() {
    assert!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["off".into()]).unwrap().is_none());
    assert_eq!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["max=4".into(), "inactive=1s".into(), "valid=2s".into()]), Ok(Some([4, 1, 2])));
    assert_eq!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["valid=2s".into()]).unwrap_err(), "\"proxy_ssl_certificate_cache\" must have the \"max\" parameter");
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &[]).unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter");
    assert_eq!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["max=0".into()]).unwrap_err(), "invalid parameter \"max=0\"");
    assert_eq!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["size=1".into()]).unwrap_err(), "invalid parameter \"size=1\"");
    assert!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["max=4".into(), "off".into()]).unwrap().is_none());
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["off".into(), "max=0".into()]).unwrap_err(), "invalid parameter \"max=0\"");
    assert_eq!(crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &["off".into(), "bogus".into()]).unwrap_err(), "invalid parameter \"bogus\"");
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["max=+5".into()]).unwrap_err(), "invalid parameter \"max=+5\"");
    let c = build_text("http { server { listen 127.0.0.1:8080; proxy_ssl_certificate $arg_c.crt; proxy_ssl_certificate_key k.key; location / { } } }").unwrap();
    assert!(c.servers[0].level.proxy_ssl.certificate_vars.is_some());
    let c = build_text("http { server { listen 127.0.0.1:8080; proxy_ssl_certificate \"\"; proxy_ssl_certificate_key \"\"; location / { } } }").unwrap();
    assert!(c.servers[0].level.proxy_ssl.certificate_vars.is_none());
}

#[test]
fn ssl_protocols() {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(protocols(&args(&["TLSv1", "TLSv1.2"])).unwrap(), [true, false]);
    assert_eq!(protocols(&args(&["tlsv1.3"])).unwrap(), [false, true]);
    assert_eq!(protocols(&args(&["TLSv1.4"])).unwrap_err(), "invalid value \"TLSv1.4\"");
    let c = build_text("events { } http { ssl_protocols TLSv1.2 tlsv1.2; server { ssl_protocols TLSv1; ssl_protocols TLSv1.3 TLSv1; } }").unwrap();
    assert_eq!(c.warnings, ["duplicate value \"tlsv1.2\" in t.conf:1", "duplicate value \"TLSv1\" in t.conf:1"]);
    assert_eq!(c.servers[0].level.ssl_protocols, [false, true]);
    let c = build_text("events { } stream { ssl_protocols TLSv1.2; server { listen 127.0.0.1:8443; ssl_protocols TLSv1.3; ssl_protocols TLSv1.2 TLSv1.3; return x; } }").unwrap();
    assert_eq!(c.warnings, ["duplicate value \"TLSv1.3\" in t.conf:1"]);
    let c = build_text("events { } mail { ssl_protocols TLSv1.2 TLSv1.2; }").unwrap();
    assert_eq!(c.warnings, ["duplicate value \"TLSv1.2\" in t.conf:1"]);
    assert_eq!(build_text("events { } stream { ssl_protocols TLSv1.2; ssl_protocols x; }").unwrap_err(), "invalid value \"x\" in t.conf:1");
    let c = build_text("http { ssl_protocols TLSv1.2; server { listen 127.0.0.1:8080; } }").unwrap();
    assert_eq!(c.servers[0].level.ssl_protocols, [true, false]);
}

#[test]
fn upstream_ssl_protocols_add_up_and_warn_as_nginx_does() {
    for m in ["proxy", "grpc", "uwsgi"] {
        let c = build_text(&format!("events {{ }} http {{ server {{ location / {{ {m}_ssl_protocols TLSv1.2; {m}_ssl_protocols TLSv1.3 tlsv1.2; }} }} }}")).unwrap();
        assert_eq!(c.warnings, ["duplicate value \"tlsv1.2\" in t.conf:1"], "{m}");
        let l = &c.servers[0].locations[0].level;
        assert_eq!([&l.proxy_ssl, &l.grpc_ssl, &l.uwsgi_ssl][["proxy", "grpc", "uwsgi"].iter().position(|n| *n == m).unwrap()].protocols, [true, true], "{m}");
        let c = build_text(&format!("events {{ }} http {{ {m}_ssl_protocols TLSv1.2; server {{ location / {{ {m}_ssl_protocols TLSv1.3; }} }} }}")).unwrap();
        assert!(c.warnings.is_empty(), "{m}");
        assert_eq!(build_text(&format!("http {{ {m}_ssl_protocols TLSv1.2; {m}_ssl_protocols x; }}")).unwrap_err(), "invalid value \"x\" in t.conf:1");
    }
    let c = build_text("events { } stream { proxy_ssl_protocols TLSv1.3; server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:9001; proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_ssl_protocols TLSv1.2 TLSv1; } }").unwrap();
    assert_eq!(c.warnings, ["duplicate value \"TLSv1.2\" in t.conf:1"]);
    assert_eq!(c.stream[0].proxy_ssl_protocols, [true, false]);
}

#[test]
fn upstream_ssl_protocols_twinx_cannot_speak_are_refused_only_where_used() {
    for m in ["proxy", "grpc", "uwsgi"] {
        let c = build_text(&format!("events {{ }} http {{ server {{ location / {{ {m}_ssl_protocols TLSv1; {m}_ssl_protocols TLSv1; }} }} }}")).unwrap();
        assert_eq!(c.warnings, ["duplicate value \"TLSv1\" in t.conf:1"], "{m}");
    }
    assert!(build_text("events { } http { server { location / { proxy_ssl_protocols TLSv1; location /a { proxy_pass https://127.0.0.1:8081; } } } }").is_err());
}

#[test]
fn ssl_session_timeout_invalid_value_is_told_as_nginx_does() {
    for conf in ["http { ssl_session_timeout x; }", "http { server { ssl_session_timeout -1; } }", "mail { auth_http 127.0.0.1:80; ssl_session_timeout x; }", "mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; ssl_session_timeout 1y1x; } }"] {
        assert_eq!(build_text(conf).unwrap_err(), "\"ssl_session_timeout\" directive invalid value in t.conf:1", "{conf}");
    }
}

#[test]
fn ssl_stapling() {
    let c = build_text("http { ssl_stapling on; ssl_stapling_verify on; ssl_stapling_responder http://127.0.0.1:8081/; server { ssl_stapling_file resp.der; } }").unwrap();
    let l = &c.servers[0].level;
    assert_eq!((l.ssl_stapling, l.ssl_stapling_verify, l.ssl_stapling_responder.as_deref()), (true, true, Some("http://127.0.0.1:8081/")));
    assert!(l.ssl_stapling_file.as_ref().unwrap().ends_with("resp.der"));
    assert!(build_text("http { ssl_stapling_responder https://a; }").is_ok());
}

#[test]
fn ssl_ocsp() {
    let c = build_text("http { ssl_ocsp leaf; ssl_ocsp_responder http://127.0.0.1:8080/x; ssl_ocsp_cache shared:OCSP:1m; ssl_verify_client optional_no_ca; server { listen 127.0.0.1:8080; ssl_ocsp_cache off; } }").unwrap();
    let level = &c.servers[0].level;
    assert_eq!((level.ssl_ocsp, level.ssl_ocsp_responder.as_deref(), level.ssl_ocsp_cache.as_deref(), level.ssl_verify_client), (Some(true), Some("http://127.0.0.1:8080/x"), None, 3));
    assert_eq!(crate::conf::ssl::ocsp_zone("shared:OCSP:1m", 4096), Ok(Some(("OCSP".to_string(), 1 << 20))));
    assert_eq!(crate::conf::ssl::ocsp_zone("shared::1m", 4096), Err("invalid OCSP cache \"shared::1m\"".to_string()));
    assert!(build_text("http { ssl_ocsp yes; }").unwrap_err().starts_with("invalid value \"yes\" in t.conf:1"));
    for text in ["http { ssl_ocsp_responder 1; }", "http { server { listen 127.0.0.1:8080; ssl_ocsp_responder 1; } }", "http { ssl_ocsp on; ssl_ocsp_responder 1; server { listen 127.0.0.1:8080; } }"] { assert!(build_text(text).is_ok(), "{text}") }
    let text = "http { ssl_ocsp on; ssl_ocsp_responder https://a; server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; } }";
    assert!(build_text(text).unwrap_err().starts_with("invalid URL prefix in OCSP responder \"https://a\""));
}

#[test]
fn ssl_session_ticket_keys_replace_those_inherited() {
    let c = build_text("http { ssl_session_ticket_key a; ssl_session_ticket_key b; server { } server { ssl_session_ticket_key c; } }").unwrap();
    let names = |i: usize| c.servers[i].level.ssl_session_ticket_key.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
    assert_eq!((names(0), names(1)), (vec!["a".to_string(), "b".to_string()], vec!["c".to_string()]));
}

#[test]
fn ssl_ciphers_of_only_dhe_suites_are_refused_without_tls13() {
    let tls = "listen 127.0.0.1:8443 ssl; ssl_reject_handshake on;";
    let refused = |at: &str| format!("\"ssl_ciphers\" allowing only DHE cipher suites is not implemented by twinx in t.conf:{at}");
    assert_eq!(build_text(&format!("http {{ ssl_protocols TLSv1.2;\nserver {{ {tls}\nssl_ciphers DHE-RSA-AES128-GCM-SHA256; }} }}")).unwrap_err(), refused("3"));
    assert_eq!(build_text(&format!("http {{ ssl_protocols TLSv1.2;\nssl_ciphers kDHE;\nserver {{ {tls} }} }}")).unwrap_err(), refused("2"));
    for text in [format!("http {{ ssl_ciphers DHE; server {{ {tls} }} }}"), format!("http {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers DHE-RSA-AES128-GCM-SHA256; server {{ {tls} }} }}"), "http { ssl_protocols TLSv1.2; ssl_ciphers DHE; server { listen 127.0.0.1:8080; } }".to_string()] {
        assert!(build_text(&text).is_ok(), "{text}");
    }
}

#[test]
fn ssl_ciphers_rustls_lacks_are_refused_without_tls13() {
    let tls = "listen 127.0.0.1:8443 ssl; ssl_reject_handshake on;";
    let refused = |list: &str, at: &str| format!("\"ssl_ciphers\" value \"{list}\" is not implemented by twinx in t.conf:{at}");
    for list in ["AES128-SHA:CAMELLIA128-SHA", "DHE-RSA-AES128-GCM-SHA256:AES128-SHA"] {
        assert_eq!(build_text(&format!("http {{ ssl_protocols TLSv1.2;\nserver {{ {tls}\nssl_ciphers {list}; }} }}")).unwrap_err(), refused(list, "3"));
        for text in [format!("http {{ ssl_ciphers {list}; server {{ {tls} }} }}"), format!("http {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers {list}; server {{ {tls} }} }}")] {
            assert!(build_text(&text).is_ok(), "{text}");
        }
    }
}

#[test]
fn ssl_session_ticket_keys_with_early_data_are_refused() {
    let tls = "listen 127.0.0.1:8443 ssl; ssl_reject_handshake on;";
    let refused = |at: &str| format!("\"ssl_session_ticket_key\" with \"ssl_early_data on\" is not implemented by twinx in t.conf:{at}");
    assert_eq!(build_text(&format!("http {{ ssl_session_ticket_key k; ssl_early_data on;\nserver {{ {tls} }} }}")).unwrap_err(), refused("2"));
    assert_eq!(build_text(&format!("http {{ ssl_session_ticket_key k;\nserver {{ {tls}\nssl_early_data on; }} }}")).unwrap_err(), refused("3"));
    assert_eq!(build_text(&format!("http {{ ssl_early_data on;\nserver {{ {tls}\nssl_session_ticket_key k; }} }}")).unwrap_err(), refused("3"));
    for text in [format!("http {{ ssl_session_ticket_key k; ssl_early_data on; ssl_session_tickets off; server {{ {tls} }} }}"), format!("http {{ ssl_session_ticket_key k; ssl_early_data on; server {{ {tls} ssl_early_data off; }} }}"), "http { ssl_session_ticket_key k; ssl_early_data on; server { listen 127.0.0.1:8080; } }".to_string()] {
        let unread = |e: String| e.starts_with("open() \"") && e.ends_with("/k\" failed (2: No such file or directory) in t.conf:1");
        assert!(build_text(&text).map_or_else(unread, |_| true), "{text}");
    }
}

#[test]
fn ssl_conf_commands() {
    for text in ["http { ssl_conf_command 1 1; }", "http { server { listen 127.0.0.1:8080; ssl_conf_command 1 1; } }"] { assert!(build_text(text).is_ok(), "{text}") }
    let text = "http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command 1 1; } }";
    assert!(build_text(text).unwrap_err().starts_with("SSL_CONF_cmd(\"1\", \"1\") failed"));
    let mut options = crate::tls::Options { verify: false, sessions: crate::tls::Sessions::default(), compress: false, ciphers: None, protocols: [true, true], prefer: true, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None, tls13: None, ktls: false };
    let commands = |c: &[(&str, &str)]| c.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
    let run = |c: &[(&str, &str)], options: &mut crate::tls::Options| server_conf_commands("ssl_conf_command", &commands(c), options);
    let files = run(&[("Options", "-SessionTicket, -ServerPreference"), ("Certificate", "/c.crt"), ("PrivateKey", "/c.key")], &mut options).unwrap();
    assert!(!options.sessions.tickets && !options.prefer);
    assert_eq!(files, [vec![PathBuf::from("/c.crt")], vec![PathBuf::from("/c.key")], Vec::new()]);
    run(&[("Options", "SessionTicket,ServerPreference,KTLS")], &mut options).unwrap();
    assert!(options.sessions.tickets && options.prefer && options.ktls);
    run(&[("options", "-sessionticket, ktls,-Ktls,-Compression")], &mut options).unwrap();
    assert!(!options.sessions.tickets && !options.ktls);
    run(&[("Options", "+KTLS")], &mut options).unwrap();
    assert!(options.ktls);
    run(&[("Options", "SessionTicket")], &mut options).unwrap();
    assert!(options.ktls);
    let refused = |what: &str| format!("{what} in \"ssl_conf_command\" is not implemented by twinx");
    for (name, value) in [("Options", "KTLS,"), ("Options", "Nothing"), ("Protocol", "TLSv1.4"), ("MinProtocol", "tlsv1.2"), ("Groups", "nothing"), ("CipherString", "NOTHING")] {
        assert_eq!(run(&[(name, value)], &mut options).unwrap_err(), format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed (SSL: error:0A000180:SSL routines::bad value:cmd={name}, value={value})"));
    }
    assert_eq!(run(&[("Ciphersuites", "TLS_NOTHING")], &mut options).unwrap_err(), "SSL_CONF_cmd(\"Ciphersuites\", \"TLS_NOTHING\") failed (SSL: error:0A0000B9:SSL routines::no cipher match error:0A000180:SSL routines::bad value:cmd=Ciphersuites, value=TLS_NOTHING)");
    assert_eq!(run(&[("Nothing", "1")], &mut options).unwrap_err(), "SSL_CONF_cmd(\"Nothing\", \"1\") failed (SSL: error:0A000182:SSL routines::unknown cmd name:cmd=Nothing)");
    for ((name, value), what) in [(("Options", "Bugs"), "\"Options Bugs\""), (("Options", "-NoRenegotiation"), "\"Options -NoRenegotiation\""), (("Options", "Compression"), "\"Options Compression\""),
        (("Protocol", "TLSv1.1"), "\"Protocol TLSv1.1\""), (("Protocol", "ALL"), "\"Protocol ALL\""), (("Ciphersuites", "TLS_AES_128_CCM_SHA256"), "\"Ciphersuites TLS_AES_128_CCM_SHA256\""),
        (("SignatureAlgorithms", "RSA+SHA256"), "\"SignatureAlgorithms\""), (("numtickets", "4"), "\"NumTickets\""), (("VerifyCAFile", "/ca.crt"), "\"VerifyCAFile\"")] {
        assert_eq!(run(&[(name, value)], &mut options).unwrap_err(), refused(what), "{name} {value}");
    }
    let fresh = || crate::tls::Options { protocols: [true, true], ..options.clone() };
    let protocols = |c: &[(&str, &str)]| { let mut o = fresh(); run(c, &mut o).map(|_| o.protocols) };
    assert_eq!(protocols(&[("MinProtocol", "TLSv1.3")]), Ok([false, true]));
    assert_eq!(protocols(&[("MaxProtocol", "TLSv1.2")]), Ok([true, false]));
    assert_eq!(protocols(&[("MaxProtocol", "TLSv1.1")]), Ok([false, false]));
    assert_eq!(protocols(&[("MinProtocol", "TLSv1.3"), ("MinProtocol", "None")]), Ok([true, true]));
    assert_eq!(protocols(&[("MinProtocol", "TLSv1.3"), ("Protocol", "TLSv1.2")]), Ok([false, true]));
    assert_eq!(protocols(&[("Protocol", "-ALL,TLSv1.3,-SSLv3")]), Ok([false, true]));
    assert_eq!(protocols(&[("Protocol", "-TLSv1.3"), ("Protocol", "+TLSv1.3")]), Ok([true, true]));
    assert_eq!(protocols(&[("Ciphersuites", "")]), Ok([true, false]));
    let mut o = fresh();
    run(&[("CipherString", "ECDHE-RSA-AES128-GCM-SHA256"), ("Groups", "X25519:P-256"), ("Ciphersuites", "TLS_CHACHA20_POLY1305_SHA256:TLS_NOTHING:TLS_AES_256_GCM_SHA384")], &mut o).unwrap();
    assert_eq!((o.ciphers.as_deref(), o.curves.as_deref()), (Some("ECDHE-RSA-AES128-GCM-SHA256"), Some("X25519:P-256")));
    let names: Vec<_> = o.tls13.unwrap().iter().map(|&id| crate::tls_names::cipher(id)).collect();
    assert_eq!(names, ["TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384"]);
    let text = "http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command RecordPadding 16; } }";
    assert_eq!(build_text(text).unwrap_err(), refused("\"RecordPadding\""));
    let c = build_text("http { ssl_conf_command Options SessionTicket; server { listen 127.0.0.1:8080; ssl_conf_command Certificate c.crt; } }").unwrap();
    let level = &c.servers[0].level;
    assert_eq!(level.ssl_conf_command.len(), 1);
    assert!(level.ssl_conf_command[0].1.ends_with("/c.crt") && level.ssl_conf_command[0].1.len() > "/c.crt".len());
}

#[test]
fn an_unimplemented_ssl_conf_command_option_is_refused_by_the_server_and_not_by_the_check() {
    let http = |level: &str, location: &str| format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; {level} location / {{ {location} }} }} }}");
    let stream = |level: &str| format!("events {{ }} stream {{ server {{ listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; proxy_ssl on; proxy_pass 127.0.0.1:8081; {level} }} }}");
    let checks = |text: &str| [twinx_engine::report::check, check_loading].map(|check| check(text.as_bytes(), Path::new("t.conf"), &crate::disk::Disk, &crate::host::Os));
    for (directive, text) in [
        ("ssl_conf_command", http("ssl_conf_command Options PrioritizeChaCha;", "")),
        ("proxy_ssl_conf_command", http("", "proxy_ssl_conf_command Options PrioritizeChaCha; proxy_pass https://127.0.0.1:8081;")),
        ("grpc_ssl_conf_command", http("", "grpc_ssl_conf_command Options PrioritizeChaCha; grpc_pass grpcs://127.0.0.1:8081;")),
        ("uwsgi_ssl_conf_command", http("", "uwsgi_ssl_conf_command Options PrioritizeChaCha; uwsgi_pass suwsgi://127.0.0.1:8081;")),
        ("ssl_conf_command", stream("ssl_conf_command Options PrioritizeChaCha;")),
        ("proxy_ssl_conf_command", stream("proxy_ssl_conf_command Options PrioritizeChaCha;")),
    ] {
        let refused = format!("\"Options PrioritizeChaCha\" in \"{directive}\" is not implemented by twinx");
        assert_eq!(build_text(&text).unwrap_err(), refused, "{text}");
        for report in checks(&text) {
            assert!(report.error.is_none(), "{text}: {:?}", report.error.map(|e| e.to_string()));
            assert!(report.notes.iter().any(|n| n.to_string().ends_with(&refused)), "{text}");
        }
        for report in checks(&text.replace("PrioritizeChaCha", "PrioritizeChaCha,Nope")) { assert!(report.error.unwrap().to_string().contains("bad value"), "{text}") }
    }
}

#[test]
fn proxy_send_lowat_is_ignored_with_a_warning_and_proxy_ssl_ciphers_is_taken() {
    let c = build_text("http { server { location / { proxy_pass http://127.0.0.1:8081; proxy_send_lowat 1k; } } }").unwrap();
    assert_eq!(c.warnings, ["\"proxy_send_lowat\" is not supported, ignored in t.conf:1"]);
    assert!(build_text("http { server { location / { proxy_send_lowat x; } } }").unwrap_err().contains("\"proxy_send_lowat\" directive invalid value"));
    let c = build_text("http { server { location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; } } }").unwrap();
    let suites: Vec<_> = c.servers[0].locations[0].level.proxy_ssl.client().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect();
    assert_eq!(suites, [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
    let e = build_text("http { server { location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_ciphers NOPE; } } }").unwrap_err();
    assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
}

#[test]
fn http3_stream_buffer_size_is_a_size_inherited_by_servers() {
    let c = build_text("http { http3_stream_buffer_size 1m; server { } server { http3_stream_buffer_size 64; } }").unwrap();
    assert_eq!((c.servers[0].level.http3_stream_buffer_size, c.servers[1].level.http3_stream_buffer_size), (1 << 20, 64));
    assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.http3_stream_buffer_size, 64 << 10);
    let e = build_text("http { http3_stream_buffer_size 1x; }").unwrap_err();
    assert!(e.contains("\"http3_stream_buffer_size\" directive invalid value"), "{e}");
    assert!(build_text("http { server { location / { http3_stream_buffer_size 1k; } } }").is_err());
}

#[test]
fn http3_and_quic_options_are_inherited_by_servers() {
    let c = build_text("http { http3 off; http3_hq on; http3_max_concurrent_streams 10; quic_active_connection_id_limit 5; quic_gso on; server { } server { http3 on; http3_hq off; http3_max_concurrent_streams 1; quic_active_connection_id_limit 3; } }").unwrap();
    let options = |l: &Level| (l.http3, l.http3_hq, l.http3_max_concurrent_streams, l.quic_active_connection_id_limit);
    assert_eq!(options(&c.servers[0].level), (false, true, 10, 5));
    assert_eq!(options(&c.servers[1].level), (true, false, 1, 3));
    assert_eq!(options(&build_text("http { server { } }").unwrap().servers[0].level), (true, false, 128, 2));
    let gso = build_text("http { quic_gso on; server { } server { quic_gso off; } }").unwrap();
    assert_eq!((gso.servers[0].level.quic_gso, gso.servers[1].level.quic_gso), (true, false));
    assert!(!build_text("http { server { } }").unwrap().servers[0].level.quic_gso);
    for (conf, err) in [
        ("http3 yes;", "invalid value \"yes\" in \"http3\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("http3_max_concurrent_streams x;", "\"http3_max_concurrent_streams\" directive invalid number in t.conf:1"),
        ("quic_active_connection_id_limit x;", "\"quic_active_connection_id_limit\" directive invalid number in t.conf:1"),
        ("quic_gso on; quic_gso on;", "\"quic_gso\" directive is duplicate in t.conf:1"),
        ("quic_gso yes;", "invalid value \"yes\" in \"quic_gso\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("server { location / { http3_hq on; } }", "\"http3_hq\" directive is not allowed here in t.conf:1"),
    ] {
        assert_eq!(build_text(&format!("http {{ {conf} }}")).unwrap_err(), err, "{conf}");
    }
}

#[test]
fn quic_host_key_must_be_a_file_with_a_key() {
    let dir = std::env::temp_dir().join(format!("twinx-quic-host-key-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("host.key"), "x".repeat(32)).unwrap();
    std::fs::write(dir.join("empty.key"), "").unwrap();
    let built = |name: &str| build(&crate::config::parse(&format!("events {{ }} http {{ server {{ quic_host_key {name}; }} }}"), Path::new("t.conf"), &crate::disk::Disk).unwrap(), &dir);
    assert_eq!(built("host.key").unwrap().servers[0].level.quic_host_key.as_deref().and_then(std::sync::OnceLock::get).map(|k| &k[..]), Some("x".repeat(32).as_bytes()));
    let empty = dir.join("empty.key");
    assert_eq!(built("empty.key").unwrap_err(), format!("\"{}\" zero key size in t.conf:1", empty.display()));
    let missing = dir.join("missing.key");
    assert_eq!(built("missing.key").unwrap_err(), format!("open() \"{}\" failed (2: No such file or directory) in t.conf:1", missing.display()));
    let later = "missing.key; } server { quic_retry maybe";
    assert!(!built("host.key; } server { quic_retry maybe").unwrap_err().contains("open()"));
    assert_eq!(built(later).unwrap_err(), format!("open() \"{}\" failed (2: No such file or directory) in t.conf:1", missing.display()));
    assert_eq!(analyzed_in(&format!("events {{ }} http {{ server {{ quic_host_key {later}; }} }}"), Path::new("t.conf"), &dir).0.unwrap_err(), format!("open() \"{}\" failed (2: No such file or directory) in t.conf:1", missing.display()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quic_retry_is_a_flag_inherited_by_servers() {
    let c = build_text("http { quic_retry on; server { } server { quic_retry off; } }").unwrap();
    assert_eq!((c.servers[0].level.quic_retry, c.servers[1].level.quic_retry), (true, false));
    assert!(!build_text("http { server { } }").unwrap().servers[0].level.quic_retry);
    assert!(build_text("http { quic_retry yes; }").is_err());
    assert!(build_text("http { server { location / { quic_retry on; } } }").is_err());
}

#[test]
fn runtime_ssl_fields_keep_their_types() {
    let level = Level::default();
    let _: &Option<Arc<crate::tls::CertCache>> = &level.ssl_certificate_cache;
    let _: [&SslTo; 3] = [&level.proxy_ssl, &level.grpc_ssl, &level.uwsgi_ssl];
    let _: fn(LevelOf<kind::Plain>) -> [SslToOf<kind::Plain>; 3] = |l| [l.proxy_ssl, l.grpc_ssl, l.uwsgi_ssl];
    assert_eq!(size_of::<LevelOf<kind::Runtime>>(), size_of::<Level>());
    assert!(size_of::<LevelOf<kind::Plain>>() <= size_of::<Level>());
}

#[test]
fn configs_built_at_once_keep_their_own_certificates() {
    use rustls::pki_types::pem::PemObject;
    let dir = std::env::temp_dir().join(format!("twinx-built-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pairs = [("a", crate::tls::tests::CERT, crate::tls::tests::KEY), ("b", crate::http::tests::CERT, crate::http::tests::KEY)];
    for (name, cert, key) in pairs {
        std::fs::write(dir.join(format!("{name}.crt")), cert).unwrap();
        std::fs::write(dir.join(format!("{name}.key")), key).unwrap();
    }
    let der = |cert: &str| format!("{:?}", rustls::pki_types::CertificateDer::from_pem_slice(cert.as_bytes()).unwrap());
    let threads: Vec<_> = (0..4).map(|t| {
        let dir = dir.clone();
        std::thread::spawn(move || {
            for round in 0..8 {
                let (name, cert, _) = pairs[(t + round) % 2];
                let path = dir.join(name).display().to_string();
                let c = build_text(&format!("http {{ server {{ listen 127.0.0.1:8443 ssl; ssl_certificate {path}.crt; ssl_certificate_key {path}.key; }} }}")).unwrap();
                let resolver = format!("{:?}", c.servers[0].tls.as_ref().unwrap().config.cert_resolver);
                assert!(resolver.contains(&der(cert)), "{name} {t} {round}");
                let other = pairs[(t + round + 1) % 2].1;
                assert!(!resolver.contains(&der(other)), "{name} {t} {round}");
            }
        })
    }).collect();
    for thread in threads { thread.join().unwrap() }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ssl_sessions_are_read_into_plain_options() {
    let c = build_text("http { ssl_session_cache builtin:1000 shared:PLAIN:1m; ssl_session_tickets off; ssl_session_timeout 10m; ssl_early_data on; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; ssl_session_cache off; } }").unwrap();
    let s = crate::conf::ssl::SessionOptions { tickets: false, cache: true, builtin: 1000, zone: Some("PLAIN".into()), timeout: 600, early_data: true };
    assert_eq!(c.servers[0].level.ssl_sessions, s);
    assert_eq!(c.servers[1].level.ssl_sessions, crate::conf::ssl::SessionOptions { cache: false, builtin: crate::tls::BUILTIN, zone: None, ..s });
    assert_eq!(build_text("http { ssl_session_tickets maybe; }").unwrap_err(), "invalid value \"maybe\" in \"ssl_session_tickets\" directive, it must be \"on\" or \"off\" in t.conf:1");
    assert_eq!(build_text("http { ssl_session_timeout x; }").unwrap_err(), "\"ssl_session_timeout\" directive invalid value in t.conf:1");
    assert_eq!(build_text("http { ssl_session_cache shared:x; }").unwrap_err(), "invalid session cache \"shared:x\" in t.conf:1");
}

#[test]
fn certificate_caches_are_built_from_their_plain_values() {
    let c = build_text("http { ssl_certificate_cache max=3 inactive=20s valid=1m; proxy_ssl_certificate_cache max=5; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; ssl_certificate_cache off; } }").unwrap();
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(format!("{:?}", c.servers[0].level.ssl_certificate_cache), format!("{:?}", crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &args(&["max=3", "inactive=20s", "valid=1m"])).unwrap().map(crate::conf::ssl_build::cert_cache_of)));
    assert_eq!(format!("{:?}", c.servers[0].level.proxy_ssl.certificate_cache), format!("{:?}", crate::conf::ssl::cert_cache_params("proxy_ssl_certificate_cache", &args(&["max=5"])).unwrap().map(crate::conf::ssl_build::cert_cache_of)));
    assert!(c.servers[1].level.ssl_certificate_cache.is_none());
    assert_eq!(build_text("http { ssl_certificate_cache inactive=1s; }").unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter in t.conf:1");
    assert_eq!(build_text("http { proxy_ssl_certificate_cache max=x; }").unwrap_err(), "invalid parameter \"max=x\" in t.conf:1");
    assert_eq!(build_text("stream { ssl_certificate_cache bogus; }").unwrap_err(), "invalid parameter \"bogus\" in t.conf:1");
}

#[test]
fn inheriting_levels_share_one_certificate_cache() {
    let c = build_text("http { ssl_certificate_cache max=3; server { listen 127.0.0.1:8080; if ($arg_s) { return 204; } location /a { if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } } server { listen 127.0.0.1:8081; ssl_certificate_cache max=4; location /c { } } server { listen 127.0.0.1:8082; } server { listen 127.0.0.1:8083; ssl_certificate_cache off; location /d { } } }").unwrap();
    let cache = |l: &Level| l.ssl_certificate_cache.clone().unwrap();
    let first_if = |l: &Level| match l.script.iter().find(|op| matches!(op, Op::If(..))) { Some(Op::If(_, _, inner, _)) => inner.clone(), _ => panic!("no if") };
    let (s, t) = (&c.servers[0], &c.servers[1]);
    let http = cache(&s.level);
    let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
    for l in [&*first_if(&s.level), &s.locations[0].level, &s.locations[1].level, &*first_if(&s.locations[0].level), &**limited, &c.servers[2].level] { assert!(Arc::ptr_eq(&http, &cache(l))) }
    assert!(!Arc::ptr_eq(&http, &cache(&t.level)));
    assert!(Arc::ptr_eq(&cache(&t.level), &cache(&t.locations[0].level)));
    assert!(c.servers[3].level.ssl_certificate_cache.is_none() && c.servers[3].locations[0].level.ssl_certificate_cache.is_none());
}

#[test]
fn ssl_to_is_built_from_its_plain_value() {
    let c = build_text("http { server { listen 127.0.0.1:8080; location /a { proxy_ssl_session_reuse off; proxy_ssl_verify_depth 3; proxy_ssl_server_name on; proxy_ssl_ciphers HIGH; grpc_ssl_conf_command Options -SessionTicket; } location /b { } } }").unwrap();
    let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
    let plain = |s: &SslTo| format!("{:?}", SslTo { tls: None, tls_id: None, ..s.clone() });
    assert_eq!(plain(&a.proxy_ssl), plain(&SslTo { session_reuse: false, verify_depth: 3, server_name: true, ciphers: Some("HIGH".into()), ..b.proxy_ssl.clone() }));
    assert_eq!(plain(&a.grpc_ssl), plain(&SslTo { conf_commands: vec![("Options".into(), "-SessionTicket".into())], file_at: [const { String::new() }; 4].into_iter().chain(["t.conf:1".to_string()]).collect::<Vec<_>>().try_into().unwrap(), ..b.grpc_ssl.clone() }));
    assert_eq!(build_text("http { proxy_ssl_verify_depth x; }").unwrap_err(), "invalid value \"x\" in \"proxy_ssl_verify_depth\" directive in t.conf:1");
    assert_eq!(build_text("http { uwsgi_ssl_verify maybe; }").unwrap_err(), "invalid value \"maybe\" in \"uwsgi_ssl_verify\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn ssl_certificate_cache_reads_plain_parameters() {
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["max=4".into(), "inactive=1s".into(), "valid=2s".into()]), Ok(Some([4, 1, 2])));
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["max=9".into()]), Ok(Some([9, 10, 60])));
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["off".into()]), Ok(None));
    assert_eq!(crate::conf::ssl::cert_cache_params("ssl_certificate_cache", &["valid=2s".into()]).unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter");
}

#[test]
fn client_certificate_caches_are_read_plain_by_directive_and_built_once() {
    let text = "events { } http { proxy_ssl_certificate_cache max=3; grpc_ssl_certificate_cache max=3; uwsgi_ssl_certificate_cache max=5 valid=1s inactive=2s; server { listen 127.0.0.1:8080; if ($arg_s) { return 204; } location /a { proxy_ssl_server_name on; if ($arg_x) { return 204; } limit_except GET { deny all; } location /a/b { } } } server { listen 127.0.0.1:8081; proxy_ssl_certificate_cache max=3; location /c { } location /d { proxy_ssl_certificate_cache off; location /d/e { } } } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    for analysis in [false, true] {
        let mut notes = Vec::new();
        let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, analysis.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
        let http = &read.config.servers[0].level;
        assert_eq!([&http.proxy_ssl, &http.grpc_ssl, &http.uwsgi_ssl].map(|s| read.cert_caches[&s.certificate_cache_id.unwrap()]), [Some([3, 10, 60]), Some([3, 10, 60]), Some([5, 2, 1])]);
        assert_eq!(read.cert_caches.len(), 5);
        assert!(read.config.servers.iter().flat_map(|s| std::iter::once(&s.level).chain(s.locations.iter().map(|l| &l.level))).all(|l| [&l.proxy_ssl, &l.grpc_ssl, &l.uwsgi_ssl].iter().all(|s| s.certificate_cache_id.is_some())));
        let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
        let caches = |l: &Level| [&l.proxy_ssl, &l.grpc_ssl, &l.uwsgi_ssl].map(|s| s.certificate_cache.clone().unwrap());
        let first_if = |l: &Level| match l.script.iter().find(|op| matches!(op, Op::If(..))) { Some(Op::If(_, _, inner, _)) => inner.clone(), _ => panic!("no if") };
        let (s, t) = (&c.servers[0], &c.servers[1]);
        let http = caches(&s.level);
        let limited = &s.locations[0].level.limit_except.as_ref().unwrap().1;
        for l in [&*first_if(&s.level), &s.locations[0].level, &s.locations[1].level, &*first_if(&s.locations[0].level), &**limited] {
            assert!(http.iter().zip(&caches(l)).all(|(a, b)| Arc::ptr_eq(a, b)));
        }
        let own = caches(&t.level);
        assert!(!Arc::ptr_eq(&http[0], &http[1]) && !Arc::ptr_eq(&http[0], &own[0]) && Arc::ptr_eq(&http[1], &own[1]) && Arc::ptr_eq(&http[2], &own[2]));
        assert!(Arc::ptr_eq(&own[0], &caches(&t.locations[0].level)[0]));
        assert!(t.locations[1..].iter().all(|l| l.level.proxy_ssl.certificate_cache.is_none() && l.level.grpc_ssl.certificate_cache.is_some()));
    }
}

#[test]
fn client_certificate_cache_errors_keep_their_text_and_place() {
    for module in ["proxy", "grpc", "uwsgi"] {
        let text = |args: &str| format!("http {{\n{module}_ssl_certificate_cache {args};\n{module}_ssl_verify_depth x;\n}}");
        let missing = format!("\"{module}_ssl_certificate_cache\" must have the \"max\" parameter in t.conf:2");
        let next = format!("invalid value \"x\" in \"{module}_ssl_verify_depth\" directive in t.conf:3");
        for (args, error) in [("valid=1s", missing.as_str()), ("max=0", "invalid parameter \"max=0\" in t.conf:2"), ("max=1", next.as_str()), ("off", next.as_str())] {
            assert_eq!(build_text(&text(args)).unwrap_err(), error);
            assert_eq!(analyzed_text(&text(args)).0.unwrap_err(), error);
        }
    }
}

#[test]
fn plain_servers_and_configs_hold_no_runtime_values() {
    let _: fn(ServerOf<kind::Plain>) -> [(); 4] = |s| [s.tls, s.tables, s.level.proxy_ssl.tls, s.level.proxy_ssl.certificate_cache];
    let _: fn(LevelOf<kind::Plain>) -> [(); 7] = |l| [l.limit_req, l.limit_conn, l.access_log, l.error_log, l.quic_host_key, l.resolver, l.ssl_certificate_cache];
    let _: fn(ConfigOf<kind::Plain>) -> [(); 6] = |c| [c.emerg_logs, c.alert_logs, c.crit_logs, c.notice_logs, c.warn_logs, c.logs];
    let _: fn(ConfigOf<kind::Plain>) -> [(); 4] = |c| [c.mail, c.stream, c.upstreams, c.caches];
}

#[test]
fn ssl_stapling_warns_of_each_certificate_it_cannot_staple() {
    let dir = std::env::temp_dir().join(format!("twinx-stapling-warn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.pem"), crate::tls::tests::CERT).unwrap();
    std::fs::write(dir.join("k.pem"), crate::tls::tests::KEY).unwrap();
    let files = format!("ssl_certificate {0}/c.pem; ssl_certificate_key {0}/k.pem;", dir.display());
    let warning = format!("\"ssl_stapling\" ignored, issuer certificate not found for certificate \"{}/c.pem\"", dir.display());
    let c = build_text(&format!("http {{ {files} ssl_stapling on; server {{ listen 127.0.0.1:8443 ssl; }} server {{ listen 127.0.0.1:8444 ssl; ssl_stapling off; }} }} stream {{ server {{ listen 127.0.0.1:9443 ssl; {files} ssl_stapling on; return a; }} }}")).unwrap();
    assert_eq!(c.warnings.iter().filter(|w| w.starts_with("\"ssl_stapling\"")).collect::<Vec<_>>(), [&warning, &warning]);
    let c = build_text(&format!("http {{ {files} ssl_stapling on; ssl_stapling_responder https://a; server {{ listen 127.0.0.1:8443 ssl; }} }}")).unwrap();
    assert_eq!(c.warnings, [warning.clone()]);
    let text = format!("events {{ }} http {{ ssl_stapling on; server {{ listen 127.0.0.1:8443 ssl; {files} }} server {{ listen 127.0.0.1:8444 ssl; ssl_certificate {0}/none.pem; ssl_certificate_key {0}/k.pem; }} }}", dir.display());
    let refused = crate::conf::build_refusing(&parse(&text, Path::new("t.conf")).unwrap(), &dir, &crate::host::Os).unwrap_err();
    assert!(refused.error.starts_with("cannot load certificate"), "{}", refused.error);
    assert_eq!(refused.warnings, [warning.clone()]);
    let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443 ssl; {files} ssl_stapling on; ssl_conf_command Certificate {0}/none.pem; ssl_conf_command PrivateKey {0}/k.pem; }} }}", dir.display());
    let refused = crate::conf::build_refusing(&parse(&text, Path::new("t.conf")).unwrap(), &dir, &crate::host::Os).unwrap_err();
    assert!(refused.error.contains("none.pem"), "{}", refused.error);
    assert_eq!(refused.warnings, [warning.clone()]);
    let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443 ssl; {files} ssl_stapling on; ssl_protocols TLSv1.1; }} }}");
    assert_eq!(crate::conf::build_refusing(&parse(&text, Path::new("t.conf")).unwrap(), &dir, &crate::host::Os).map(|c| c.warnings).unwrap_or_else(|r| r.warnings), [warning]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ssl_ech_file_is_ignored_with_a_warning_in_each_server_that_does_tls() {
    use twinx_engine::nginx_version::{with, NginxVersion};
    let warned = "\"ssl_ech_file\" is not supported on this platform, ignored";
    let pair = "ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key;";
    let http = format!("events {{ }} http {{ ssl_ech_file missing.pem; server {{ listen 127.0.0.1:8443 ssl; {pair} }} server {{ listen 127.0.0.1:8080; }} server {{ listen 127.0.0.1:8444 ssl; ssl_reject_handshake on; }} }}");
    let stream = format!("events {{ }} stream {{ server {{ listen 127.0.0.1:9443 ssl; {pair} ssl_ech_file a.pem; ssl_ech_file b.pem; return x; }} server {{ listen 127.0.0.1:9000; ssl_ech_file a.pem; return x; }} }}");
    for minor in ["1.29", "1.30", "1.31"] {
        with(NginxVersion::find(minor).ok(), || {
            assert_eq!(build_text(&http).unwrap().warnings, [warned; 2], "{minor}");
            assert_eq!(build_text(&stream).unwrap().warnings, [warned], "{minor}");
        });
    }
    with(NginxVersion::find("1.28").ok(), || {
        assert_eq!(build_text(&http).unwrap_err(), "unknown directive \"ssl_ech_file\" in t.conf:1");
        assert_eq!(build_text(&stream).unwrap_err(), "unknown directive \"ssl_ech_file\" in t.conf:1");
    });
}
