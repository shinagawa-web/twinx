use super::*;

#[test]
fn mail_buffers_and_the_auth_http_timeout_are_inherited_by_servers() {
    let built = build_text("mail { auth_http 127.0.0.1:80; imap_client_buffer 64; auth_http_timeout 1s; server { listen 127.0.0.1:143; } server { listen 127.0.0.1:144; protocol imap; proxy_buffer 1k; imap_client_buffer 8k; auth_http_timeout 500ms; } }").unwrap();
    let options = |s: &Arc<crate::mail::Server>| (s.imap_client_buffer, s.proxy_buffer, s.auth_http_timeout.as_millis());
    assert_eq!(built.mail.iter().map(options).collect::<Vec<_>>(), [(64, 4096, 1000), (8192, 1024, 500)]);
    for (conf, err) in [
        ("imap_client_buffer x;", "\"imap_client_buffer\" directive invalid value in t.conf:1"),
        ("proxy_buffer x;", "\"proxy_buffer\" directive invalid value in t.conf:1"),
        ("proxy_buffer 1k; proxy_buffer 1k;", "\"proxy_buffer\" directive is duplicate in t.conf:1"),
    ] {
        assert_eq!(build_text(&format!("mail {{ auth_http 127.0.0.1:80; server {{ listen 127.0.0.1:143; {conf} }} }}")).unwrap_err(), err, "{conf}");
    }
}

#[test]
fn mail_servers_are_refused_as_nginx_refuses_them() {
    let err = |t: &str| build_text(t).unwrap_err();
    let dir = std::env::temp_dir().join(format!("twinx-mail-refused-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.crt"), crate::tls::tests::CERT).unwrap();
    std::fs::write(dir.join("c.key"), crate::tls::tests::KEY).unwrap();
    let commanded = |command: &str| err(&format!("mail {{ auth_http 127.0.0.1:80; ssl_certificate {0}/c.crt; ssl_certificate_key {0}/c.key; ssl_conf_command {command}; server {{ listen 127.0.0.1:8993 ssl; protocol imap; }} }}", dir.display()));
    let c = build_text("mail { server { listen 127.0.0.1:8025; protocol imap; auth_http 127.0.0.1:81; auth_http 127.0.0.1:82; } }").unwrap();
    assert_eq!(c.mail[0].auth_http.as_ref().map(|a| crate::unix::of(&a.addr).port()), Some(82));
    assert_eq!(err("mail { server { listen 127.0.0.1:8025; protocol smtp; } }"), "no \"auth_http\" is defined for server in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; } }"), "unknown mail protocol for server in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { protocol smtp; } }"), "no \"listen\" is defined for server in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; starttls on; } }"), "no \"ssl_certificate\" is defined for the \"starttls\" directive in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; listen 127.0.0.1:8025; } }"), "duplicate \"127.0.0.1:8025\" address and port pair in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtpx; } }"), "unknown protocol \"smtpx\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; pop3_auth plain foo; server { listen 127.0.0.1:8025; protocol pop3; } }"), "invalid value \"foo\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol pop3; starttls maybe; } }"), "invalid value \"maybe\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025 foo; protocol pop3; } }"), "invalid parameter \"foo\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; imap_capabilities; }"), "invalid number of arguments in \"imap_capabilities\" directive in t.conf:1");
    assert_eq!(err("mail { } mail { }"), "\"mail\" directive is duplicate in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8993 ssl; protocol imap; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
    assert_eq!(err(&format!("mail {{ auth_http 127.0.0.1:80; ssl_password_file {0}/c.crt; ssl_password_file {0}/c.key; }}", dir.display())), "\"ssl_password_file\" directive is duplicate in t.conf:1");
    assert_eq!(commanded("Protocol TLSv1.4"), "SSL_CONF_cmd(\"Protocol\", \"TLSv1.4\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=Protocol, value=TLSv1.4)");
    assert_eq!(commanded("NumTickets 1"), "\"NumTickets\" in \"ssl_conf_command\" is not implemented by twinx");
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_protocols TLSv9; }"), "invalid value \"TLSv9\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_cache shared:x; }"), "invalid session cache \"shared:x\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_cache shared:MAILSSL:1m; server { listen 127.0.0.1:8993; ssl_session_cache shared:MAILSSL:2m; } }"), "the size 2097152 of shared memory zone \"MAILSSL\" conflicts with already declared size 1048576 in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_tickets maybe; }"), "invalid value \"maybe\" in \"ssl_session_tickets\" directive, it must be \"on\" or \"off\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_verify_client maybe; }"), "invalid value \"maybe\" in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; max_errors x; }"), "\"max_errors\" directive invalid number in t.conf:1");
    assert_eq!(build_text("mail { auth_http 127.0.0.1:80; max_errors 2; server { listen 127.0.0.1:8025; protocol smtp; } }").unwrap().mail[0].max_errors, 2);
    assert_eq!(err("mail { auth_http 127.0.0.1:80; auth_http_pass_client_cert maybe; }"), "invalid value \"maybe\" in \"auth_http_pass_client_cert\" directive, it must be \"on\" or \"off\" in t.conf:1");
    let built = build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:8143; protocol imap; } }").unwrap();
    assert_eq!(built.mail.iter().map(|s| s.protocol).collect::<Vec<_>>(), [crate::mail::Protocol::Smtp, crate::mail::Protocol::Imap]);
    let built = build_text("mail { auth_http 127.0.0.1:80; proxy_timeout 15s; server { listen 127.0.0.1:25; error_log stderr info; error_log stderr debug; } server { listen 127.0.0.1:110; proxy_timeout 1s; } }").unwrap();
    assert_eq!(built.mail.iter().map(|s| (s.error_log.iter().map(|l| l.1).collect::<Vec<_>>(), s.proxy_timeout.as_secs())).collect::<Vec<_>>(), [(vec![1, 0], 15), (vec![], 1)]);
    let built = build_text("mail { auth_http 127.0.0.1:80; proxy_protocol on; proxy_smtp_auth on; auth_http_header X-A 1; set_real_ip_from 127.0.0.1; server { listen 127.0.0.1:25 proxy_protocol; } server { listen 127.0.0.1:26; protocol smtp; xclient off; auth_http_header X-B 2; auth_http_header X-C 3; set_real_ip_from 10.0.0.0/8; } }").unwrap();
    let (a, b) = (&built.mail[0], &built.mail[1]);
    assert_eq!((a.proxy_protocol.len(), b.proxy_protocol.len(), a.send_proxy_protocol, a.smtp_auth, a.xclient, b.xclient), (1, 0, true, true, true, false));
    assert_eq!((a.auth_http_headers.as_str(), b.auth_http_headers.as_str()), ("X-A: 1\r\n", "X-B: 2\r\nX-C: 3\r\n"));
    assert_eq!((a.real_ip_from.len(), b.real_ip_from.len()), (1, 1));
    let built = build_text("mail { auth_http 127.0.0.1:80; resolver 127.0.0.1:5353; resolver_timeout 2s; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; resolver off; } server { listen 127.0.0.1:27; protocol smtp; resolver_timeout 1s; } }").unwrap();
    assert_eq!(built.mail.iter().map(|s| s.resolver.as_ref().map(|r| r.1.as_secs())).collect::<Vec<_>>(), [Some(2), None, Some(1)]);
    let built = build_text("mail { auth_http 127.0.0.1:80; smtp_client_buffer 1k; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; smtp_client_buffer 128; } }").unwrap();
    assert_eq!(built.mail.iter().map(|s| s.client_buffer).collect::<Vec<_>>(), [1024, 128]);
    let built = build_text("mail { auth_http 127.0.0.1:80; smtp_greeting_delay 500ms; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; smtp_greeting_delay 0; } }").unwrap();
    assert_eq!(built.mail.iter().map(|s| s.greeting_delay.as_millis()).collect::<Vec<_>>(), [500, 0]);
    assert_eq!(err("mail { auth_http 127.0.0.1:80; smtp_client_buffer x; }"), "\"smtp_client_buffer\" directive invalid value in t.conf:1");
    assert_eq!(err("mail { auth_http 127.0.0.1:80; proxy_smtp_auth maybe; }"), "invalid value \"maybe\" in \"proxy_smtp_auth\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn mail_servers_without_tls_skip_the_tls_checks_as_nginx_does() {
    let skipped = "ssl_dhparam nosuch.pem; ssl_ciphers NOPE; ssl_ecdh_curve nosuch; ssl_verify_client on; ssl_client_certificate nosuch.crt; ssl_trusted_certificate nosuch.crt; ssl_crl nosuch.crl; ssl_session_ticket_key nosuch.key; ssl_conf_command Protocol TLSv1.4;";
    for text in [
        "mail { auth_http 127.0.0.1:80; ssl_certificate a.pem; server { listen 127.0.0.1:8143; protocol imap; } }".to_string(),
        "mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8143; protocol imap; ssl_certificate a.pem; } }".to_string(),
        "mail { auth_http 127.0.0.1:80; starttls on; ssl_certificate a.pem; server { listen 127.0.0.1:8143; protocol imap; starttls off; } }".to_string(),
        format!("mail {{ auth_http 127.0.0.1:80; ssl_certificate a.pem; {skipped} server {{ listen 127.0.0.1:8143; protocol imap; }} }}"),
        format!("mail {{ auth_http 127.0.0.1:80; server {{ listen 127.0.0.1:8025; protocol smtp; ssl_certificate a.pem; ssl_certificate_key a.key; {skipped} }} }}"),
    ] {
        assert!(build_text(&text).is_ok(), "{text}");
    }
    for (text, mode) in [
        ("mail { auth_http 127.0.0.1:80; ssl_certificate a.pem; server { listen 127.0.0.1:8993 ssl; protocol imap; } }", "listen ... ssl"),
        ("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8143; protocol imap; starttls on; ssl_certificate a.pem; } }", "starttls"),
        ("mail { auth_http 127.0.0.1:80; starttls only; server { listen 127.0.0.1:8143; protocol imap; ssl_certificate a.pem; } }", "starttls"),
        ("mail { auth_http 127.0.0.1:80; ssl_certificate a.pem; ssl_verify_client on; server { listen 127.0.0.1:8993 ssl; protocol imap; } }", "listen ... ssl"),
    ] {
        let e = build_text(text).unwrap_err();
        assert_eq!(e, format!("no \"ssl_certificate_key\" is defined for the \"{mode}\" directive in t.conf:1"), "{text}");
    }
}

fn mail_tls_error(name: &str, line: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("m.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("m.key"), crate::http::tests::KEY).unwrap();
    std::fs::write(dir.join("short.ticket"), [7u8; 20]).unwrap();
    let at = dir.display();
    let line = line.replace("DIR", &at.to_string());
    let text = format!("mail {{ auth_http 127.0.0.1:80;\nserver {{ listen 127.0.0.1:8993 ssl; protocol imap; ssl_certificate {at}/m.crt; ssl_certificate_key {at}/m.key;\n{line}\n}}\n}}");
    let error = build_text(&text).err().unwrap_or_default();
    std::fs::remove_dir_all(&dir).unwrap();
    (dir, error)
}

#[test]
fn mail_ssl_ciphers_that_match_nothing_are_refused_without_a_place() {
    let (_, error) = mail_tls_error("mail-ciphers", "ssl_ciphers NOPE;");
    assert!(error.starts_with("SSL_CTX_set_cipher_list(\"NOPE\") failed (SSL: ") && error.ends_with("no cipher match)"), "{error}");
    let (_, error) = mail_tls_error("mail-ciphers-dhe", "ssl_protocols TLSv1.2; ssl_ciphers DHE-RSA-AES128-GCM-SHA256;");
    assert_eq!(error, format!("{} in t.conf:3", crate::tls_names::DHE_ONLY));
}

#[test]
fn mail_ticket_key_errors_name_the_end_of_the_mail_block() {
    for (name, line) in [("mail-ticket", "ssl_session_ticket_key DIR/none;"), ("mail-ticket-command", "ssl_session_ticket_key DIR/none; ssl_conf_command Nope on;")] {
        let (dir, error) = mail_tls_error(name, line);
        assert_eq!(error, format!("open() \"{}/none\" failed (2: No such file or directory) in t.conf:5", dir.display()), "{line}");
    }
    let (dir, error) = mail_tls_error("mail-ticket-short", "ssl_session_ticket_key DIR/short.ticket;");
    assert_eq!(error, format!("\"{}/short.ticket\" must be 48 or 80 bytes in t.conf:5", dir.display()));
}

#[test]
fn mail_ssl_options_are_read_and_checked_as_nginx_does() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("mail-ssl.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("mail-ssl.key"), crate::http::tests::KEY).unwrap();
    std::fs::write(dir.join("mail-ssl.ticket"), [7u8; 80]).unwrap();
    let tls = "auth_http 127.0.0.1:80; ssl_certificate mail-ssl.crt; ssl_certificate_key mail-ssl.key;";
    let build = |mail: &str, server: &str| build_text(&format!("mail {{ {tls} {mail} server {{ listen 127.0.0.1:8993 ssl; protocol imap; {server} }} }}"));
    let err = |mail: &str, server: &str| build(mail, server).err().unwrap_or_default();
    let all = "ssl_certificate_compression on; ssl_ecdh_curve X25519:prime256v1; ssl_session_ticket_key mail-ssl.ticket; ssl_verify_depth 2; ssl_verify_client on; ssl_client_certificate mail-ssl.crt; proxy on;";
    assert!(build(all, "").is_ok());
    assert!(build("", all).is_ok());
    assert_eq!(err("ssl_ecdh_curve nosuch;", ""), "SSL_CTX_set1_curves_list(\"nosuch\") failed");
    assert!(err("", "ssl_session_ticket_key nosuch.key;").starts_with("open() \""), "{}", err("", "ssl_session_ticket_key nosuch.key;"));
    assert!(build("ssl_session_ticket_key nosuch.key;", "ssl_session_ticket_key mail-ssl.ticket;").is_ok());
    assert!(build("ssl_crl nosuch.pem;", "").is_ok());
    assert!(err("ssl_crl nosuch.pem; ssl_verify_client on; ssl_client_certificate mail-ssl.crt;", "").starts_with("cannot load CRL \""));
    assert!(err("ssl_dhparam nosuch.pem;", "").starts_with("BIO_new_file(\""));
    assert!(build_text(&format!("mail {{ {tls} ssl_dhparam nosuch.pem; server {{ listen 127.0.0.1:8025; protocol smtp; }} }}")).is_ok());
    for (conf, e) in [
        ("ssl_certificate_compression maybe;", "invalid value \"maybe\" in \"ssl_certificate_compression\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("ssl_verify_depth x;", "\"ssl_verify_depth\" directive invalid number in t.conf:1"),
        ("ssl_verify_depth -1;", "\"ssl_verify_depth\" directive invalid number in t.conf:1"),
        ("ssl_crl a; ssl_crl b;", "\"ssl_crl\" directive is duplicate in t.conf:1"),
        ("ssl_dhparam a; ssl_dhparam b;", "\"ssl_dhparam\" directive is duplicate in t.conf:1"),
        ("ssl_ecdh_curve auto; ssl_ecdh_curve auto;", "\"ssl_ecdh_curve\" directive is duplicate in t.conf:1"),
        ("ssl_verify_depth 1 2;", "invalid number of arguments in \"ssl_verify_depth\" directive in t.conf:1"),
        ("proxy maybe;", "invalid value \"maybe\" in \"proxy\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("proxy on; proxy off;", "\"proxy\" directive is duplicate in t.conf:1"),
    ] {
        assert_eq!(err(conf, ""), e, "{conf}");
        assert_eq!(err("", conf), e, "{conf}");
    }
    assert_eq!(build_text("http { proxy on; }").unwrap_err(), "\"proxy\" directive is not allowed here in t.conf:1");
}

#[test]
fn resolver_timeout_millis() {
    let built = build_text("mail { auth_http 127.0.0.1:80; resolver 127.0.0.1:5353; resolver_timeout 200ms; server { listen 127.0.0.1:25; } }").unwrap();
    assert_eq!(built.mail[0].resolver.as_ref().unwrap().1, Duration::from_millis(200));
}

#[test]
fn a_mail_server_block_is_read_into_plain_data() {
    use crate::conf::mail::mail_server;
    use crate::mail::{Protocol, Starttls};
    let block = parse("server {\nlisten 127.0.0.1:8993 ssl;\nlisten 127.0.0.1:8143 proxy_protocol backlog=10;\n}", Path::new("t.conf")).unwrap();
    let level = MailLevel { server_name: Some("mx".into()), auth_http: Some("127.0.0.1:80/auth".into()), protocol: Some(Protocol::Imap), starttls: Some((Starttls::Only, "t.conf:1".into())), max_errors: 3, imap_client_buffer: 8192, ..MailLevel::default() };
    let mut seen = Vec::new();
    let (server, ssl_at) = mail_server(&crate::host::Os, &block[0], &level, &mut seen, false).unwrap();
    let a = twinx_engine::addr::Socket::Inet("127.0.0.1:8993".parse().unwrap());
    let b = twinx_engine::addr::Socket::Inet("127.0.0.1:8143".parse().unwrap());
    assert_eq!((server.listen.clone(), server.ssl.clone(), server.proxy_protocol.clone(), server.binds.clone()), (vec![a.clone(), b.clone()], vec![a.clone()], vec![b.clone()], vec![b.clone()]));
    assert_eq!(seen, [a, b]);
    assert_eq!(ssl_at.as_deref(), Some("t.conf:2"));
    assert_eq!((server.protocol, server.name.as_str(), server.starttls, server.max_errors, server.imap_client_buffer), (Protocol::Imap, "mx", Starttls::Only, 3, 8192));
    assert_eq!(server.auth_http.map(|h| (crate::unix::of(&h.addr).port(), h.uri)), Some((80, "/auth".to_string())));
    assert_eq!(mail_server(&crate::host::Os, &block[0], &level, &mut seen, false).unwrap_err(), "duplicate \"127.0.0.1:8993\" address and port pair in t.conf:2");
}

#[test]
fn mail_servers_are_built_from_the_read_plain_servers() {
    use crate::mail::{Protocol, Starttls};
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("mail-built.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("mail-built.key"), crate::http::tests::KEY).unwrap();
    let text = "events { } mail { auth_http 127.0.0.1:80/auth; timeout 5s; resolver 127.0.0.1:5353; error_log stderr info; server { listen 127.0.0.1:8025; protocol smtp; proxy_timeout 7s; } server { listen 127.0.0.1:8993 ssl; listen 127.0.0.1:8143 proxy_protocol; protocol imap; timeout 6s; auth_http 127.0.0.1:81/other; auth_http_timeout 2s; resolver_timeout 3s; ssl_certificate mail-built.crt; ssl_certificate_key mail-built.key; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.mail.iter().map(|r| (r.server.listen.len(), r.server.ssl.len(), r.server.protocol)).collect::<Vec<_>>(), [(1, 0, Protocol::Smtp), (2, 1, Protocol::Imap)]);
    assert_eq!(read.mail[0].server.resolver.map(|id| read.resolvers[&id].clone()), Some(crate::resolver::Params::parse(&["127.0.0.1:5353".to_string()], "", &crate::host::Os, false, &mut crate::config::Notes::default()).unwrap()));
    assert_eq!(read.mail.iter().map(|r| r.error_log.clone()).collect::<Vec<_>>(), [vec![(0, 1)], vec![(0, 1)]]);
    let c = super::super::build_read(read, &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let addr = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    assert_eq!(c.mail.len(), 2);
    let (a, b) = (&c.mail[0], &c.mail[1]);
    assert_eq!((&a.listen, &a.ssl, &a.proxy_protocol, a.protocol, a.starttls), (&vec![addr(8025)], &Vec::new(), &Vec::new(), Protocol::Smtp, Starttls::Off));
    assert_eq!((&b.listen, &b.ssl, &b.proxy_protocol, b.protocol, b.starttls), (&vec![addr(8993), addr(8143)], &vec![addr(8993)], &vec![addr(8143)], Protocol::Imap, Starttls::Off));
    assert!(a.tls.is_none() && b.tls.is_some());
    let auth = |s: &crate::mail::Server| s.auth_http.as_ref().map(|h| (crate::unix::of(&h.addr), h.uri.clone()));
    assert_eq!((auth(a), auth(b)), (Some((addr(80), "/auth".to_string())), Some((addr(81), "/other".to_string()))));
    let timeouts = |s: &crate::mail::Server| [s.timeout, s.proxy_timeout, s.auth_http_timeout, s.resolver.as_ref().unwrap().1].map(|t| t.as_secs());
    assert_eq!((timeouts(a), timeouts(b)), ([5, 7, 60, 30], [6, 86400, 2, 3]));
    assert!(Arc::ptr_eq(&a.resolver.as_ref().unwrap().0, &b.resolver.as_ref().unwrap().0));
    assert!(Arc::ptr_eq(&a.error_log[0].0, &b.error_log[0].0) && a.error_log[0].0.file.get().is_some());
}

#[test]
fn mail_auth_values_given_twice_warn_as_nginx_does() {
    let dup = |v: &str| format!("duplicate value \"{v}\" in t.conf:1");
    let c = build_text("mail { imap_auth plain login; imap_auth PLAIN; pop3_auth apop apop; smtp_auth none cram-md5 none; }").unwrap();
    assert_eq!(c.warnings, [dup("PLAIN"), dup("apop"), dup("none")]);
}

#[test]
fn mail_listen_without_a_port_gets_port_zero_and_guesses_no_protocol() {
    let c = build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1; listen [::1]; protocol imap; } }").unwrap();
    assert_eq!(c.mail[0].listen.iter().map(|a| a.to_string()).collect::<Vec<_>>(), ["127.0.0.1:0", "[::1]:0"]);
    assert_eq!(build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1; } }").unwrap_err(), "unknown mail protocol for server in t.conf:1");
    assert_eq!(build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1; protocol smtp; } server { listen 127.0.0.1; protocol smtp; } }").unwrap_err(), "duplicate \"127.0.0.1:0\" address and port pair in t.conf:1");
}

#[test]
fn mail_auth_and_capabilities_are_refused_as_nginx_refuses_them_at_every_minor() {
    use twinx_engine::nginx_version::{with, NginxVersion};
    let conf = |d: &str| format!("mail {{ auth_http 127.0.0.1:80; {d} server {{ listen 127.0.0.1:2525; protocol smtp; }} }}");
    let dup = |v: &str| format!("duplicate value \"{v}\" in t.conf:1");
    for n in 18..=31 {
        let minor = format!("1.{n}");
        with(NginxVersion::find(&minor).ok(), || {
            for (d, v) in [("smtp_auth plain digest-md5;", "digest-md5"), ("smtp_auth apop;", "apop"), ("imap_auth plain apop;", "apop"), ("imap_auth none;", "none"), ("pop3_auth plain login;", "login"), ("pop3_auth none;", "none")] {
                assert_eq!(build_text(&conf(d)).unwrap_err(), format!("invalid value \"{v}\" in t.conf:1"), "{minor} {d}");
            }
            let c = build_text(&conf("imap_auth plain PLAIN; pop3_auth apop apop; smtp_auth none cram-md5 NONE;")).unwrap();
            assert_eq!(c.warnings, [dup("PLAIN"), dup("apop"), dup("NONE")], "{minor}");
            let c = build_text(&conf("smtp_capabilities SIZE PIPELINING; imap_capabilities IMAP4rev1 \"\" x; pop3_capabilities TOP USER; smtp_auth External LOGIN; imap_auth CRAM-MD5 external; pop3_auth APOP Cram-Md5 external;")).unwrap();
            assert!(c.warnings.is_empty(), "{minor}");
        });
    }
}
