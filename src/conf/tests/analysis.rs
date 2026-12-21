use super::*;

#[test]
fn dropped_array_entries() {
    let dropped = |text: &str| analyzed_text(text).0.unwrap().advice;
    let warning = |kind: &str, name: &str, outer: &str, inner: &str| (format!("t.conf:{inner}"), format!("\"{kind} {name}\" of t.conf:{outer} is dropped by the \"{kind}\""));
    assert_eq!(dropped("http {\nadd_header X-A a;\nserver {\nadd_header X-B b;\n} }"), [warning("add_header", "X-A", "2", "4")]);
    assert_eq!(dropped("http {\nadd_header X-A a;\nadd_header X-C c always;\nserver {\nlocation / {\nadd_header X-B b always;\n} } }"),
        [warning("add_header", "X-A", "2", "6"), warning("add_header", "X-C", "3", "6")]);
    assert_eq!(dropped("http { server {\nlocation / {\nadd_header X-A a;\nif ($arg_a) {\nadd_header X-B b;\n} } } }"), [warning("add_header", "X-A", "3", "5")]);
    assert_eq!(dropped("http {\nproxy_set_header X-A a;\nserver { location / {\nproxy_set_header X-B b;\n} } }"), [warning("proxy_set_header", "X-A", "2", "4")]);
    assert_eq!(dropped("http {\nadd_header X-A a;\nserver { location / { location /b {\nadd_header X-B b;\n} } } }"), [warning("add_header", "X-A", "2", "4")]);
    assert!(dropped("http { add_header X-A a; server { add_header x-a b; add_header X-B b; } }").is_empty());
    assert!(dropped("http { add_header X-A a; server { location / { return 200; } } }").is_empty());
    assert!(dropped("http { server { location / { add_header X-A a; if ($arg_a) { return 200; } } } }").is_empty());
    assert!(dropped("http { proxy_set_header X-A a; server { add_header X-B b; } }").is_empty());
    assert!(dropped("http { server { location / { proxy_set_header X-A a; } location /b { proxy_set_header X-B b; } } }").is_empty());
    assert!(dropped("http { add_header X-A a; server { add_header_inherit merge; add_header X-B b; location / { add_header X-C c; } } }").is_empty());
    assert!(dropped("http { add_header X-A a; server { add_header_inherit off; add_header X-B b; } }").is_empty());
    assert_eq!(dropped("http { add_header_inherit merge;\nadd_header X-A a; server { location / {\nadd_header_inherit on; add_header X-B b; } } }"), [warning("add_header", "X-A", "2", "3")]);
    assert!(dropped("http { add_header X-A a; server { add_trailer_inherit merge; add_header X-B b; } }").len() == 1);
}

#[test]
fn proxy_pass_slash_mismatches() {
    let found = |text: &str| analyzed_text(&format!("http {{ server {{\n{text}\n}} }}")).0.unwrap().advice;
    let warning = |pass: &str, loc: &str, request: &str, sent: &str| (String::from("t.conf:3"), format!("\"proxy_pass {pass}\" in location \"{loc}\" of t.conf:2 sends a request for \"{request}\" upstream as \"{sent}\", as the location and the URI part disagree about the trailing slash"));
    assert_eq!(found("location /api/ {\nproxy_pass http://127.0.0.1:8081/v1;\n}"), [warning("http://127.0.0.1:8081/v1", "/api/", "/api/x", "/v1x")]);
    assert_eq!(found("location /api {\nproxy_pass http://127.0.0.1:8081/;\n}"), [warning("http://127.0.0.1:8081/", "/api", "/api/x", "//x")]);
    assert_eq!(found("location ^~ /api {\nproxy_pass http://127.0.0.1:8081/v1/;\n}"), [warning("http://127.0.0.1:8081/v1/", "/api", "/api/x", "/v1//x")]);
    assert_eq!(found("location / {\nproxy_pass http://unix:/tmp/s.sock:/v1;\n}"), [warning("http://unix:/tmp/s.sock:/v1", "/", "/x", "/v1x")]);
    assert_eq!(found("location / { location /api/ {\nproxy_pass https://b/v1;\n} }").len(), 1);
    for text in ["location /api/ { proxy_pass http://b; }", "location /api/ { proxy_pass http://b/; }", "location /api { proxy_pass http://b/v1; }",
        "location = /api { proxy_pass http://b/v1/; }", "location ~ ^/api { proxy_pass http://b; }", "location /api { proxy_pass http://unix:/tmp/s.sock; }",
        "location /api/ { proxy_pass http://b/v1$request_uri; }", "location /api/ { rewrite ^ /x break; proxy_pass http://b/v1; }"] {
        assert!(found(text).is_empty(), "{text}");
    }
}

#[test]
fn fastcgi_traps_same_on_reload_and_in_parallel() {
    let warned = || analyzed_text("http { server {\nlocation /x { fastcgi_pass 127.0.0.1:9000; }\n} }").0.unwrap().advice;
    let first = warned();
    assert_eq!(first.len(), 1);
    assert_eq!(warned(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(warned)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
}

#[test]
fn fastcgi_traps_found() {
    let warned = |text: &str| analyzed_text(&format!("http {{ server {{\n{text}\n}} }}")).0.unwrap().advice;
    let script = "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;";
    let w = warned("location /x { fastcgi_pass 127.0.0.1:9000; }");
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, "t.conf:2");
    assert!(w[0].1.starts_with("no \"fastcgi_param SCRIPT_FILENAME\" applies"), "{}", w[0].1);
    assert_eq!(warned("location /x { fastcgi_param QUERY_STRING $query_string; fastcgi_pass 127.0.0.1:9000; }").len(), 1);
    let w = warned(&format!("{script}\nlocation /x {{ fastcgi_param A b; fastcgi_pass 127.0.0.1:9000; }}"));
    assert_eq!(w.iter().map(|w| w.1.split_once(':').map_or("", |s| s.0)).collect::<Vec<_>>(), ["\"fastcgi_param SCRIPT_FILENAME\" of t.conf", "no \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\""]);
    assert!(warned(&format!("{script}\nlocation /x {{ fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
    assert!(warned(&format!("location /x {{ {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
    assert!(warned("location /x { }").is_empty());
    for loc in ["location ~ \\.php$", "location ~ \\.php", "location ~* \\.PHP$", "location ~ [^/]\\.php(/|$)"] {
        let w = warned(&format!("{loc} {{ {script} fastcgi_split_path_info ^(.+\\.php)(/.+)$; fastcgi_pass 127.0.0.1:9000; }}"));
        assert_eq!(w.len(), 1, "{loc}");
        assert!(w[0].1.contains("without checking that the script exists"), "{}", w[0].1);
    }
    for check in ["try_files $uri =404;", "try_files $fastcgi_script_name =404;", "if (!-f $request_filename) { return 404; }"] {
        assert!(warned(&format!("location ~ \\.php$ {{ {check} {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty(), "{check}");
    }
    assert!(warned(&format!("location = /index.php {{ {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
}

#[test]
fn fastcgi_unread_include_is_unknown() {
    let (c, notes) = analyzed("http { server { location /x { include /nonexistent/fastcgi_params; fastcgi_pass 127.0.0.1:9000; } } }");
    assert!(c.unwrap().advice.is_empty());
    assert!(notes.iter().any(|n| n.contains("is not known: an include was not read")), "{notes:?}");
}

#[test]
fn location_order_traps() {
    let warned = |text: &str| analyzed_text(&format!("http {{ server {{\n{text}\n}} }}")).0.unwrap().advice;
    let at = |line: u32| format!("t.conf:{line}");
    assert_eq!(warned("location /static/ { }\nlocation ~ \\.(js|css)$ { }"),
        [(at(2), "location \"~ \\.(js|css)$\" of t.conf:3 answers \"/static/a.js\" instead of location \"/static/\": nginx tries the regexes before a prefix without \"^~\"".to_string())]);
    assert!(warned("location ~ ^/api/v2 { }\nlocation /api/ { }")[0].1.contains(" answers \"/api/v2\" "));
    assert_eq!(warned("location ~* \\.png$ { }\nlocation /images/ { }").len(), 1);
    assert_eq!(warned("location ~ \\.php$ { }\nlocation ~ \\.php$ { }"),
        [(at(3), "location \"~ \\.php$\" is never used: location \"~ \\.php$\" of t.conf:2 before it matches every URI it matches".to_string())]);
    assert_eq!(warned("location ~ . { }\nlocation ~ \\.js$ { }"),
        [(at(3), "location \"~ \\.js$\" is never used: location \"~ .\" of t.conf:2 before it matches every URI".to_string())]);
    assert_eq!(warned("location ~* \\.JPG$ { }\nlocation ~ \\.JPG$ { }").len(), 1);
    assert!(warned("location ^~ /static/ { }\nlocation ~ \\.js$ { }").is_empty());
    assert!(warned("location /static/ { }\nlocation ~ ^/api/ { }").is_empty());
    assert!(warned("location /static/ { }\nlocation ^~ /static/a { }\nlocation ~ ^/static/a { }").is_empty());
    assert!(warned("location / { }\nlocation ~ \\.php$ { }").is_empty());
    assert!(warned("location /a/ { location ~ \\.js$ { } }\nlocation ~ \\.css$ { }").is_empty());
    assert!(warned("location ~ \\.JPG$ { }\nlocation ~* \\.JPG$ { }").is_empty());
    assert!(warned("location ~ \\.js$ { }\nlocation ~ \\.css$ { }").is_empty());
    assert_eq!(regex_sample("^/(?<x>a|b)[0-9]+\\.(js|css)$"), "/a0.js");
    assert!(build_text("http { server { location /s/ { } location ~ \\.js$ { } } }").unwrap().advice.is_empty());
}

#[test]
fn try_files_skipped_by_if() {
    let warned = |text: &str| analyzed_text(text).0.unwrap().advice;
    let warning = |tf: &str, at: &str| (format!("t.conf:{at}"), format!("\"try_files\" of t.conf:{tf} is not run when the \"if\" matches"));
    assert_eq!(warned("http { server { location / {\ntry_files $uri /f;\nif ($arg_a) {\nset $x 1;\n} } } }"), [warning("2", "3")]);
    assert_eq!(warned("http { server { location / {\nif ($arg_a) { add_header X-A a; }\ntry_files $uri /f;\n}\nlocation /b { location /b/c {\ntry_files $uri /f;\nif ($arg_b) { rewrite ^ /x break; } } } } }"),
        [warning("3", "2"), warning("6", "7")]);
    assert_eq!(warned("http { server { location / {\ntry_files $uri /f;\nif ($arg_a) { rewrite ^/a /x; } } } }"), [warning("2", "3")]);
    assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { return 404; } } } }").is_empty());
    assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ /x last; } } } }").is_empty());
    assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ /x redirect; } } } }").is_empty());
    assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ http://a/; } } } }").is_empty());
    assert!(warned("http { server { location / { if ($arg_a) { set $x 1; } } } }").is_empty());
    assert!(warned("http { server { try_files $uri /f; if ($arg_a) { set $x 1; } location / { if ($arg_a) { set $x 1; } } } }").is_empty());
}

#[test]
fn conflicting_server_names() {
    let conflicts = |servers: &str| build_text(&format!("http {{\n{servers}\n}}")).unwrap().conflicts;
    let warning = |_at: &str, name: &str, addr: &str| (String::new(), format!("conflicting server name \"{name}\" on {addr}, ignored"));
    assert_eq!(conflicts("server { listen *:8080; }\nserver { listen 0.0.0.0:8080; }"), [warning("3", "", "0.0.0.0:8080")]);
    assert_eq!(conflicts("server { listen 8080; }\nserver { listen 8080; }\nserver { listen 8081; listen 8080; }"), [warning("3", "", "0.0.0.0:8080"), warning("4", "", "0.0.0.0:8080")]);
    assert_eq!(conflicts("server { listen 8080; server_name A.example.com; }\nserver { listen 8080; server_name a.example.com b; }"), [warning("3", "a.example.com", "0.0.0.0:8080")]);
    assert_eq!(conflicts("server { listen [::]:8080; }\nserver { listen [::]:8080; }"), [warning("3", "", "[::]:8080")]);
    assert_eq!(conflicts("server { listen 8080; server_name example.com; }\nserver { listen 8080; server_name .example.com; }"), [warning("3", ".example.com", "0.0.0.0:8080")]);
    assert_eq!(conflicts("server { listen 8080; server_name *.example.com; }\nserver { listen 8080; server_name .example.com; }"), [warning("3", ".example.com", "0.0.0.0:8080")]);
    assert_eq!(conflicts("server { listen 8080; server_name www.*; }\nserver { listen 8080; server_name www.*; }"), [warning("3", "www.*", "0.0.0.0:8080")]);
    assert!(conflicts("server { listen 8080; server_name a; }\nserver { listen 8080; server_name b; }").is_empty());
    assert!(conflicts("server { listen 8080; server_name ~^a; }\nserver { listen 8080; server_name ~^a; }").is_empty());
    assert!(conflicts("server { listen 8080; server_name a a; }").is_empty());
    let tls = "ssl_certificate t.crt; ssl_certificate_key t.key;";
    let quic = |servers: &str| analyzed_text(&format!("http {{ {tls}\n{servers}\n}}")).0.unwrap().conflicts;
    assert!(quic("server { listen 443 ssl; server_name a; }\nserver { listen 443 quic; server_name a; }").is_empty());
    assert_eq!(quic("server { listen 443 quic; server_name a; }\nserver { listen 443 quic; server_name a; }"), [warning("3", "a", "0.0.0.0:443")]);
    assert_eq!(quic("server { listen 443 quic; }\nserver { listen 443 quic; }"), [warning("3", "", "0.0.0.0:443")]);
    assert_eq!(quic("server { listen 443 ssl; listen 443 quic; server_name a; }\nserver { listen 443 ssl; listen 443 quic; server_name a; }"), vec![warning("3", "a", "0.0.0.0:443"); 2]);
    assert!(conflicts("server { listen 127.0.0.1:8080; }\nserver { listen 0.0.0.0:8080; }\nserver { listen 8081; }").is_empty());
}

#[test]
fn conflicting_stream_server_names() {
    let conflicts = |text: &str| build_text(text).unwrap().conflicts;
    let warning = |_at: &str, name: &str, addr: &str| (String::new(), format!("conflicting server name \"{name}\" on {addr}, ignored"));
    assert_eq!(conflicts("stream {\nserver { listen 8080; return a; }\nserver { listen 8080; return b; }\n}"), [warning("3", "", "0.0.0.0:8080")]);
    assert_eq!(conflicts("stream {\nserver { listen 8080; server_name A.example.com; return a; }\nserver { listen 8080; server_name a.example.com b; return b; }\n}"),
        [warning("3", "a.example.com", "0.0.0.0:8080")]);
    assert_eq!(conflicts("stream {\nserver { listen 8080; server_name *.example.com; return a; }\nserver { listen 8080; server_name .example.com; return b; }\n}"),
        [warning("3", ".example.com", "0.0.0.0:8080")]);
    assert!(conflicts("stream {\nserver { listen 8080; server_name a; return a; }\nserver { listen 8080; server_name b; return b; }\n}").is_empty());
    assert!(conflicts("stream {\nserver { listen 8080; return a; }\nserver { listen 8080 udp; return b; }\n}").is_empty());
    assert!(conflicts("stream {\nserver { listen 8080; server_name ~^a; return a; }\nserver { listen 8080; server_name ~^a; return b; }\n}").is_empty());
    assert_eq!(conflicts("stream {\nserver { listen 8080; return a; }\nserver { listen 8080; return b; }\n}\nhttp {\nserver { listen 8081; }\nserver { listen 8081; }\n}"),
        [warning("3", "", "0.0.0.0:8080"), warning("7", "", "0.0.0.0:8081")]);
}

#[test]
fn worker_connections_over_the_open_file_limit() {
    use twinx_engine::conf::analysis::open_files;
    assert_eq!(open_files(2048, None, 1024).as_deref(), Some("2048 worker_connections exceed open file resource limit: 1024"));
    assert_eq!(open_files(2048, Some(1000), 1024).as_deref(), Some("2048 worker_connections exceed open file resource limit: 1000"));
    assert_eq!(open_files(2048, Some(4096), 1024), None);
    assert_eq!(open_files(2048, Some(2048), 1024), None);
    assert_eq!(open_files(1024, None, 1024), None);
    assert_eq!(open_files(512, Some(100), 1024), None);
}

#[test]
fn analysis_knows_a_variable_from_a_skipped_directive() {
    let text = "http {\nmap $http_upgrade $skipped_map_upgrade { default upgrade; '' close; }\ngeo $skipped_geo_inner { default 0; 10.0.0.0/8 1; }\nperl_set $skipped_split 'sub { }';\nserver {\nlisten 127.0.0.1:8080;\nif ($skipped_geo_inner) { return 403; }\nlocation / {\nproxy_set_header Connection $skipped_map_upgrade;\nadd_header X-Variant $skipped_split;\nproxy_pass http://127.0.0.1:8081;\n}\n}\n}\n";
    let (built, notes) = analyzed(text);
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, [
        "t.conf:4: unknown directive \"perl_set\"",
        "t.conf:4: the value of $skipped_split (\"perl_set\") is not known",
    ]);
}

#[test]
fn analysis_does_not_look_into_the_entries_of_a_data_block() {
    let text = "http {\nsplit_clients $remote_addr $data_split { 50% gzip_proxied; * accept_mutex; }\nmap $uri $data_map { default 0; gzip_proxied 1; accept_mutex 2; }\nserver { listen 127.0.0.1:8080; add_header X $data_map$data_split; }\n}\n";
    let (built, notes) = analyzed(text);
    assert!(built.is_ok(), "{built:?}");
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn analysis_knows_the_variables_of_nginx_that_twinx_does_not_provide() {
    let text = "http {\nlog_format f '$upstream_cache_etag $grpc_internal_trailers';\nserver {\nlisten 127.0.0.1:8080;\nadd_header X ${upstream_cache_last_modified}.$upstream_cache_etag;\nadd_header Y $grpc_internal_trailers;\n}\n}\n";
    let (built, notes) = analyzed(text);
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, [
        "t.conf:2: the value of $upstream_cache_etag is not known: twinx does not provide it",
        "t.conf:2: the value of $grpc_internal_trailers is not known: twinx does not provide it",
        "t.conf:5: the value of $upstream_cache_last_modified is not known: twinx does not provide it",
    ]);
    let (built, _) = analyzed("http { server { listen 127.0.0.1:8080; add_header X $upstream_cache_etag$nope; } }");
    assert!(built.unwrap_err().starts_with("unknown \"nope\" variable"));
    assert!(build_text("http { server { listen 127.0.0.1:8080; add_header X $upstream_cache_etag; } }").unwrap_err().starts_with("unknown \"upstream_cache_etag\" variable"));
}

#[test]
fn unprovided_variables_are_noted_the_same_on_reload_and_in_parallel() {
    let text = "http {\nlog_format f '$upstream_cache_etag';\nserver {\nlisten 127.0.0.1:8080;\nadd_header X $grpc_internal_trailers$upstream_cache_etag;\n}\n}\n";
    let noted = move || analyzed(text).1;
    let first = noted();
    assert_eq!(first, [
        "t.conf:2: the value of $upstream_cache_etag is not known: twinx does not provide it",
        "t.conf:5: the value of $grpc_internal_trailers is not known: twinx does not provide it",
    ]);
    assert_eq!(noted(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(noted)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
}

#[test]
fn analysis_notes_a_stream_geo_source_that_twinx_does_not_provide() {
    let text = "events { }\nstream {\ngeo $ssl_curves $stream_geo { default 0; 10.0.0.0/8 1; }\nserver { listen 1; return 1; }\n}\n";
    let noted = move || analyzed(text);
    let (built, notes) = noted();
    assert!(built.is_ok(), "{built:?}");
    assert!(notes.contains(&"t.conf:3: the value of $ssl_curves is not known: twinx does not provide it".to_string()), "{notes:?}");
    assert_eq!(noted().1, notes);
}

#[test]
fn analysis_still_stops_at_an_undefined_variable() {
    let text = "http { perl_set $skipped_defined 'sub { }'; server { listen 127.0.0.1:8080; location / { add_header X $skipped_undefined; } } }";
    let (built, _) = analyzed(text);
    let err = built.unwrap_err();
    assert!(err.starts_with("unknown \"skipped_undefined\" variable"), "{err}");
}

#[test]
fn analysis_reads_the_variable_each_skipped_directive_defines() {
    let names = ["map $a $v1 { }", "geo $a $v2 { }", "geo $v3 { }", "split_clients $a $v4 { }", "perl_set $v5 'sub { }';", "js_set $v6 m.f;", "set_by_lua $v7 'return 1';", "set_by_lua_block $v8 { return 1; }", "set_by_lua_file ${v9} f.lua;", "userid_p3p x;"];
    let parsed = parse(&names.join("\n"), Path::new("t.conf")).unwrap();
    let vars: Vec<Option<&str>> = parsed.iter().map(defined_variable).collect();
    assert_eq!(vars, [None, None, None, None, Some("v5"), Some("v6"), Some("v7"), Some("v8"), Some("v9"), None]);
}

#[test]
fn analysis_skips_what_twinx_does_not_implement() {
    let text = "http {\nperl_set $b 'sub { }';\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nimage_filter_buffer x;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\nstream { server { listen 1; } }\n";
    let (built, notes) = analyzed(text);
    let config = built.unwrap();
    assert_eq!(config.servers[0].locations.len(), 2);
    assert_eq!(notes, [
        "t.conf:2: unknown directive \"perl_set\"",
        "t.conf:2: the value of $b (\"perl_set\") is not known",
        "t.conf:6: \"image_filter_buffer\" directive is not supported by twinx: it needs libgd",
        "t.conf:8: host \"late.invalid\" not resolved",
    ]);
    let (built, notes) = analyzed("events { } http { upstream u { server 127.0.0.1:8081; perl d; } server { if ($uri) { perl b; } location / { if ($uri) { perl c; } limit_except GET { perl a; } } } }");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, ["t.conf:1: unknown directive \"perl\""; 4]);
    assert_eq!(build_text("stream { server { listen 1; return 1; ssl_ech_file x; } }").unwrap_err(), "\"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys in t.conf:1");
    assert_eq!(build_text("http { brotli on; }").unwrap_err(), "unknown directive \"brotli\" in t.conf:1");
}

#[test]
fn analysis_notes_what_a_directive_twinx_has_does_not_implement() {
    let text = "http {\ncharset_map koi8-r utf-8 { C0 D18E; }\ncharset_map koi8-r windows-1251 { C0 FE; }\nserver { listen 127.0.0.1:8080; }\n}\nstream { }\n";
    let (built, notes) = analyzed(text);
    assert_eq!(built.unwrap().servers.len(), 1);
    assert_eq!(notes, ["t.conf:2: \"charset_map\" to \"utf-8\" is not implemented by twinx"]);
    let (built, notes) = analyzed("http {\nserver {\nset $proxy_host x;\nlocation / { set $proxy_port 1; }\n}\n}");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, ["t.conf:3: \"set\" of the \"$proxy_host\" variable is not implemented by twinx", "t.conf:4: \"set\" of the \"$proxy_port\" variable is not implemented by twinx"]);
    assert_eq!(analyzed("http { charset_map utf-8 koi8-r { } }").0.unwrap_err(), "\"charset_map\" with \"utf-8\" charset should be given in the second column in t.conf:1");
    assert_eq!(build_text("http { charset_map koi8-r utf-8 { C0 D18E; } }").unwrap_err(), "\"charset_map\" to \"utf-8\" is not implemented by twinx in t.conf:1");
    assert_eq!(build_text("http { server { set $proxy_port 1; } }").unwrap_err(), "\"set\" of the \"$proxy_port\" variable is not implemented by twinx in t.conf:1");
}

#[test]
fn analysis_keeps_what_it_skips_at_each_level() {
    let text = "http {\nfastcgi_param A 1;\nserver {\nfastcgi_param B 2;\nfastcgi_param C 3 if_not_empty;\nfastcgi_index i.php;\nlocation /a {\nfastcgi_param D 4;\nif ($uri) { set $x 1; }\n}\nlocation /b {\nlocation /b/c { }\n}\n}\n}\n";
    let config = analyzed(text).0.unwrap();
    let (s, a, b, c) = (&config.servers[0], &config.servers[0].locations[0].level, &config.servers[0].locations[1].level, &config.servers[0].locations[2].level);
    let at = |l: &Level, name: &str, inherited: bool| {
        let found: Vec<_> = if inherited { l.skipped_inherited(name).collect() } else { l.skipped_here(name).collect() };
        found.iter().map(|s| format!("{} {} {}:{} {}", s.name, s.args.join(" "), s.file, s.line, s.level)).collect::<Vec<_>>()
    };
    assert_eq!(at(&s.level, "fastcgi_param", false), ["fastcgi_param B 2 t.conf:4 server", "fastcgi_param C 3 if_not_empty t.conf:5 server"]);
    assert_eq!(at(&s.level, "fastcgi_index", false), ["fastcgi_index i.php t.conf:6 server"]);
    assert_eq!(at(a, "fastcgi_param", true), ["fastcgi_param D 4 t.conf:8 location"]);
    assert_eq!(at(a, "fastcgi_index", true), ["fastcgi_index i.php t.conf:6 server"]);
    assert!(at(a, "fastcgi_index", false).is_empty());
    assert!(at(b, "fastcgi_param", false).is_empty());
    assert_eq!(at(b, "fastcgi_param", true), at(&s.level, "fastcgi_param", true));
    assert_eq!(at(c, "fastcgi_param", true), at(&s.level, "fastcgi_param", true));
    let http = analyzed("http { fastcgi_param A 1; server { } }").0.unwrap();
    assert_eq!(at(&http.servers[0].level, "fastcgi_param", true), ["fastcgi_param A 1 t.conf:1 http"]);
    let Some(Op::If(_, _, inner, _)) = a.script.first() else { panic!("{:?}", a.script) };
    assert_eq!(at(inner, "fastcgi_param", true), ["fastcgi_param D 4 t.conf:8 location"]);
    assert!(build_text("http { server { } }").unwrap().servers[0].level.skipped.is_empty());
}

#[test]
fn analysis_refuses_a_skipped_directive_where_nginx_does_not_allow_it() {
    let refused = |text: &str| analyzed(text).0.unwrap_err();
    assert_eq!(refused("userid_p3p x;\nevents { }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(refused("events { }\nhttp {\nserver {\nlocation / {\nmap $a $b { }\n}\n}\n}"), "\"map\" directive is not allowed here in t.conf:5");
    assert_eq!(refused("events { userid_p3p x; }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(refused("events { } http { server { if ($uri) { userid_p3p x; } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(refused("events { } http { server { location / { if ($uri) { userid_p3p x; } } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(refused("events { } http { server { location / { limit_except GET { userid_p3p x; } } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    assert_eq!(refused("events { } http { upstream u { server 127.0.0.1:1; userid_p3p x; } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
    let (built, notes) = analyzed("events { } stream { upstream u { server 127.0.0.1:1; } server { listen 1; ssl_ech_file x; proxy_pass u; } }");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, ["t.conf:1: \"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys"]);
    assert_eq!(build_text("stream { server { listen 1; return 1; ssl_ech_file x; } }").unwrap_err(), "\"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys in t.conf:1");
}

#[test]
fn analysis_reads_stream_and_mail_with_the_table() {
    let refused = |text: &str| analyzed(text).0.unwrap_err();
    let not_allowed = |name: &str, line: usize| format!("\"{name}\" directive is not allowed here in t.conf:{line}");
    let invalid = |name: &str, line: usize| format!("invalid number of arguments in \"{name}\" directive in t.conf:{line}");
    assert_eq!(refused("events { }\nstream {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"), not_allowed("userid_p3p", 5));
    assert_eq!(refused("events { }\nstream {\nuserid_p3p x;\n}"), not_allowed("userid_p3p", 3));
    assert_eq!(refused("events { }\nstream {\nserver {\nlisten 1;\nproxy_timeout;\n}\n}"), invalid("proxy_timeout", 5));
    assert_eq!(refused("events { }\nstream {\nupstream u {\nserver 127.0.0.1:1;\nproxy_timeout 1s;\n}\n}"), not_allowed("proxy_timeout", 5));
    assert_eq!(refused("events { }\nmail {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"), not_allowed("userid_p3p", 5));
    assert_eq!(refused("events { }\nmail {\nserver {\nlisten 1;\nprotocol;\n}\n}"), invalid("protocol", 5));
    assert_eq!(refused("events { }\nhttp {\nproxy_timeout 1s;\n}"), not_allowed("proxy_timeout", 3));
    let text = "events { }\nstream {\nssl_ech_file x;\nserver {\nlisten 127.0.0.1:9000;\nproxy_pass 127.0.0.1:9001;\n}\n}\nmail {\nauth_http 127.0.0.1:9002;\nserver {\nlisten 127.0.0.1:2525;\nprotocol smtp;\n}\n}\nhttp { server { listen 127.0.0.1:8080; } }\n";
    let (built, notes) = analyzed(text);
    let built = built.unwrap();
    assert_eq!((built.servers.len(), built.mail.len(), built.stream.len()), (1, 1, 1));
    assert_eq!(notes, ["t.conf:3: \"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys"]);
    let (built, notes) = analyzed("events { } stream { server { listen 1; foo_bar 1; } }");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes.last().unwrap(), "t.conf:1: unknown directive \"foo_bar\", perhaps from a third-party module");
}

#[test]
fn analysis_checks_the_variables_stream_uses() {
    let read = |text: &str| analyzed(text).0.map(|_| ());
    assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn \"$remote_addr ${ssl_preread_server_name}\";\n}\n}"), Ok(()));
    assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nproxy_pass $m;\n}\nmap $remote_addr $m { default 127.0.0.1:1; }\n}"), Ok(()));
    assert_eq!(read("events { }\nstream {\nmap $remote_addr $n { ~(?<oct>\\d+) $oct; }\nserver {\nlisten 1;\nset $s $n;\nreturn \"$s$1\";\n}\n}"), Ok(()));
    assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn $request_uri;\n}\n}"), Err("unknown \"request_uri\" variable in t.conf:5".into()));
    assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn ${nope}x;\n}\n}"), Err("unknown \"nope\" variable in t.conf:5".into()));
    assert_eq!(read("events { }\nstream {\nmap $nope $m { default 1; }\n}"), Err("unknown \"nope\" variable in t.conf:3".into()));
    assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nproxy_ssl_ciphers $nope;\n}\n}"), Ok(()));
    assert_eq!(read("events { }\nmail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 1;\nprotocol smtp;\nauth_http_header X-V $nope;\n}\n}"), Ok(()));
}

#[test]
fn analysis_skips_what_nginx_does_not_have_either() {
    let text = "http {\nmore_set_headers \"X: y\";\nserver {\nlisten 127.0.0.1:8080;\nmodsecurity on;\nlocation / {\ncontent_by_lua_block { ngx.say(\"}\") }\naccess_by_lua_file x.lua;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\n";
    let (built, notes) = analyzed(text);
    let config = built.unwrap();
    assert_eq!(config.servers[0].locations.len(), 2);
    assert_eq!(notes, [
        "t.conf:2: unknown directive \"more_set_headers\", perhaps from a third-party module",
        "t.conf:5: unknown directive \"modsecurity\", perhaps from a third-party module",
        "t.conf:7: \"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run",
        "t.conf:8: \"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run",
        "t.conf:10: host \"late.invalid\" not resolved",
    ]);
    let (built, notes) = analyzed("http { types { text/html html; } server { listen 127.0.0.1:8080; geoip2 /x.mmdb { $c country; } } }");
    assert!(built.is_ok(), "{built:?}");
    assert_eq!(notes, ["t.conf:1: unknown directive \"geoip2\", perhaps from a third-party module"]);
    assert_eq!(build_text("http { more_set_headers \"X: y\"; }").unwrap_err(), "unknown directive \"more_set_headers\" in t.conf:1");
    assert_eq!(build_text("http { server { modsecurity on; } }").unwrap_err(), "unknown directive \"modsecurity\" in t.conf:1");
    assert_eq!(build_text("http { server { location / { access_by_lua_file x.lua; } } }").unwrap_err(), "unknown directive \"access_by_lua_file\" in t.conf:1");
}

#[test]
fn analysis_does_not_take_the_entries_of_a_data_block_as_directives() {
    let mut passed = 0;
    for (name, block) in DATA_BLOCK_CONFS {
        let text = format!("events {{ }}\nhttp {{\n{block}\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{ }}\nlocation /after {{ }}\n}}\n}}\n");
        let (built, notes) = analyzed(&text);
        let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(config.servers[0].locations.len(), 2, "{name}");
        assert_eq!(notes, Vec::<String>::new(), "{name}");
        for n in &notes {
            assert!(!n.contains("unknown directive") && !n.contains("is Lua") && !n.contains("\"gzip_proxied\""), "{name}: {n}");
        }
        passed += 1;
    }
    assert_eq!((passed, DATA_BLOCKS.len()), (5, 5));
    assert!(DATA_BLOCK_CONFS.iter().all(|(n, _)| DATA_BLOCKS.contains(n)));
}

#[test]
fn analysis_notes_and_skips_every_lua_directive() {
    let lua = "{\nlocal t = { proxy_pass = 1, gzip_proxied = \"}\" }\nif ngx.var.uri then ngx.say(\"{\") end\nmore_set_headers(t)\n}";
    let mut passed = 0;
    for &(name, block) in crate::lua_directives::LUA_DIRECTIVES {
        let directive = if block { format!("{name} {lua}") } else { format!("{name} 'ngx.say(1)';") };
        let text = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{\n{directive}\n}}\nlocation /after {{ }}\n}}\n}}\n");
        let (built, notes) = analyzed(&text);
        let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(config.servers[0].locations.len(), 2, "{name}");
        assert_eq!(notes, [format!("t.conf:6: \"{name}\" is Lua (lua-nginx-module), which twinx does not run")], "{name}");
        passed += 1;
    }
    assert_eq!(passed, 88);
    assert_eq!(crate::lua_directives::LUA_DIRECTIVES.iter().filter(|l| l.1).count(), 19);
    assert!(crate::lua_directives::LUA_DIRECTIVES.iter().all(|l| !nginx_has(l.0)));
}

#[test]
fn analysis_notes_and_skips_a_directive_nginx_does_not_have() {
    let names = ["more_set_headers \"X: y\";", "vhost_traffic_status_zone;", "brotli on;", "modsecurity on;", "geoip2 /x.mmdb {\n$c country;\nproxy_pass x;\n}"];
    let mut passed = 0;
    for directive in names {
        let name = directive.split([' ', ';']).next().unwrap();
        let text = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{\n{directive}\n}}\nlocation /after {{ }}\n}}\n}}\n");
        let (built, notes) = analyzed(&text);
        let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(config.servers[0].locations.len(), 2, "{name}");
        assert_eq!(notes, [format!("t.conf:6: unknown directive \"{name}\", perhaps from a third-party module")], "{name}");
        passed += 1;
    }
    assert_eq!(passed, 5);
}

#[test]
fn analysis_opens_logs_as_dev_null() {
    let dir = analysis_dir("logs");
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.display();
    let text = format!("error_log {d}/main.log; http {{ access_log {d}/access.log; error_log {d}/none/http.log; server {{ access_log {d}/none/server.log combined; }} }}");
    let (built, notes) = analyzed(&text);
    let config = built.unwrap();
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(config.logs.len(), 4);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "no log is made");
    assert!(build_text(&text).unwrap_err().starts_with(&format!("open() \"{d}/none/http.log\" failed")));
    assert!(dir.join("main.log").exists() && dir.join("access.log").exists());
}

#[test]
fn analysis_looks_up_no_user() {
    let (built, notes) = analyzed_as("user no-such-user no-such-group; http { }", &Accounts(false));
    assert!(built.unwrap().user.is_none() && notes.is_empty());
    assert_eq!(analyzed_as("user no-such-user no-such-group; http { }", &Accounts(true)).0.unwrap_err(), "getpwnam(\"no-such-user\") failed in t.conf:1");
    assert_eq!(built_as("user no-such-user; http { }", &Accounts(true)).unwrap_err(), "getpwnam(\"no-such-user\") failed in t.conf:1");
    assert_eq!(built_as("http { }", &Accounts(true)).unwrap().user.map(|u| (u.uid, u.gid)), Some((65534, 65534)));
    assert!(built_as("http { }", &Accounts(false)).unwrap().user.is_none());
    assert!(analyzed_as("http { }", &Accounts(true)).0.unwrap().user.is_none());
}

#[test]
fn analysis_loads_no_certificate() {
    let text = "http { ssl_certificate no.crt; server { listen 127.0.0.1:8443 ssl; ssl_certificate_key no.key; ssl_verify_client on; ssl_client_certificate ca.crt; ssl_crl crl.pem; ssl_trusted_certificate t.crt;\nssl_password_file p; ssl_session_ticket_key k; ssl_stapling on; ssl_stapling_file s.der; ssl_conf_command Certificate c.crt; ssl_conf_command PrivateKey c.key; ssl_conf_command Options -SessionTicket; } }";
    assert!(build_text(text).is_err());
    let (built, notes) = analyzed(text);
    assert!(built.unwrap().servers[0].tls.is_none());
    assert_eq!(notes, [
        "t.conf:1: ssl_certificate \"no.crt\" not loaded", "t.conf:1: ssl_certificate_key \"no.key\" not loaded",
        "t.conf:1: ssl_client_certificate \"ca.crt\" not loaded", "t.conf:1: ssl_crl \"crl.pem\" not loaded", "t.conf:1: ssl_trusted_certificate \"t.crt\" not loaded",
        "t.conf:2: ssl_password_file \"p\" not loaded", "t.conf:2: ssl_session_ticket_key \"k\" not loaded", "t.conf:2: ssl_stapling_file \"s.der\" not loaded",
        "t.conf:2: ssl_conf_command \"c.crt\" not loaded", "t.conf:2: ssl_conf_command \"c.key\" not loaded",
    ]);
    let (built, notes) = analyzed("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key; } }");
    assert!(built.is_ok() && notes.is_empty(), "{notes:?}");
}

#[test]
fn analysis_loads_no_proxy_certificate() {
    let text = "http { server { location / { proxy_pass https://127.0.0.1:8443; proxy_ssl_certificate no.crt; proxy_ssl_certificate_key no.key;\nproxy_ssl_password_file p; proxy_ssl_verify on; proxy_ssl_trusted_certificate ca.crt; proxy_ssl_crl crl.pem; } } }";
    assert!(build_text(text).is_err());
    let (built, notes) = analyzed(text);
    assert!(built.unwrap().servers[0].locations[0].level.proxy_ssl.client().is_none());
    assert_eq!(notes, [
        "t.conf:1: proxy_ssl_certificate \"no.crt\" not loaded", "t.conf:1: proxy_ssl_certificate_key \"no.key\" not loaded",
        "t.conf:2: proxy_ssl_password_file \"p\" not loaded", "t.conf:2: proxy_ssl_trusted_certificate \"ca.crt\" not loaded", "t.conf:2: proxy_ssl_crl \"crl.pem\" not loaded",
    ]);
    let (built, notes) = analyzed("http { server { location / { proxy_pass https://127.0.0.1:8443; proxy_ssl_certificate $arg_c; proxy_ssl_certificate_key $arg_k; } } }");
    assert!(built.unwrap().servers[0].locations[0].level.proxy_ssl.certificate_vars.is_some() && notes.is_empty());
}

#[test]
fn analysis_resolves_no_host() {
    let text = "http { upstream u { server no-such-host.invalid:8081; server 127.0.0.1:8082; }\nserver { listen no-such-host.invalid:8080; listen 127.0.0.1:8090; listen [::1]:8091; listen 8092; listen *:8093;\nlocation /u { proxy_pass http://u; } location /n { proxy_pass https://other.invalid/n; } location /a { proxy_pass http://127.0.0.1:8083; } } }";
    let (built, notes) = analyzed(text);
    let config = built.unwrap();
    let s = &config.servers[0];
    let shown: Vec<String> = s.listen.iter().map(|a| twinx_engine::listen::shown(&crate::host::Os, "no-such-host.invalid:8080", &(*a).into())).collect();
    assert_eq!(shown, ["no-such-host.invalid:8080", "127.0.0.1:8090", "[::1]:8091", "0.0.0.0:8092", "0.0.0.0:8093"]);
    let peers = |i: usize| s.locations[i].level.proxy.as_ref().unwrap().upstream.peers.iter().map(|p| p.addr.clone()).collect::<Vec<_>>();
    assert_eq!(peers(0), [Addr::Name("no-such-host.invalid".into(), 8081), Addr::Inet("127.0.0.1:8082".parse().unwrap())]);
    assert_eq!(peers(1), [Addr::Name("other.invalid".into(), 443)]);
    assert_eq!(peers(2), [Addr::Inet("127.0.0.1:8083".parse().unwrap())]);
    assert_eq!(notes, ["t.conf:1: host \"no-such-host.invalid\" not resolved", "t.conf:2: host \"no-such-host.invalid\" not resolved", "t.conf:3: host \"other.invalid\" not resolved"]);
    assert_eq!(build_text(text).unwrap_err(), "host not found in upstream \"no-such-host.invalid:8081\" in t.conf:1");
    assert_eq!(analyzed("http { upstream u { server a.invalid:0; } }").0.unwrap_err(), "invalid port in upstream \"a.invalid:0\" in t.conf:1");
    assert_eq!(analyzed("http { server { listen a.invalid:0; } }").0.unwrap_err(), "invalid port in \"a.invalid:0\" of the \"listen\" directive in t.conf:1");
    assert!(analyzed("http { server { listen a.invalid:80; listen b.invalid:80; } }").0.is_ok());
    assert_eq!(analyzed("http { server { listen a.invalid:80; listen a.invalid:80; } }").0.unwrap_err(), "a duplicate listen a.invalid:80 in t.conf:1");
}

#[test]
fn analysis_notes_an_unknown_log_format() {
    let text = "http { server { access_log a.log main; } }";
    assert_eq!(build_text(text).unwrap_err(), "unknown log format \"main\" in t.conf:1");
    let (built, notes) = analyzed(text);
    assert_eq!(built.unwrap().servers[0].level.access_log.len(), 1);
    assert_eq!(notes, ["t.conf:1: unknown log format \"main\", read as \"combined\""]);
}

#[test]
fn analysis_notes_a_listen_ssl_without_certificate() {
    let text = "http { server { listen 127.0.0.1:8443 ssl; }\nserver { listen 127.0.0.1:8443 ssl; server_name b; } }";
    assert_eq!(build_text(text).unwrap_err(), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
    let (built, notes) = analyzed(text);
    assert!(built.is_ok());
    assert_eq!(notes, ["t.conf:1: no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive"]);
}

#[test]
fn analysis_notes_a_host_name_in_resolver() {
    let text = "http { resolver 127.0.0.1 no-such-host.invalid [::1]:5353 valid=5s; server { } }";
    assert_eq!(build_text(text).unwrap_err(), "host not found in resolver \"no-such-host.invalid\" in t.conf:1");
    let (built, notes) = analyzed(text);
    assert!(built.unwrap().servers[0].level.resolver.is_some());
    assert_eq!(notes, ["t.conf:1: host \"no-such-host.invalid\" not resolved"]);
    assert_eq!(analyzed("http { resolver a.invalid:x; }").0.unwrap_err(), "invalid port in resolver \"a.invalid:x\" in t.conf:1");
}

#[test]
fn analysis_reads_to_the_end_and_creates_nothing() {
    let dir = analysis_dir("nothing");
    let d = dir.display();
    let text = format!("user nobody;\nerror_log {d}/logs/error.log;\nhttp {{\ninclude {d}/conf.d/*.conf;\ninclude {d}/mime.types;\nresolver resolver.invalid;\nupstream app {{ server app.invalid:8080; }}\nserver {{\nlisten site.invalid:443 ssl;\nssl_certificate {d}/tls/site.crt;\nssl_certificate_key {d}/tls/site.key;\naccess_log {d}/logs/access.log main;\nlocation / {{ proxy_pass http://app; }}\nlocation /api {{ proxy_pass https://api.invalid:8443; proxy_ssl_verify on; proxy_ssl_trusted_certificate {d}/tls/ca.crt; }}\n}}\n}}\n");
    assert!(parse(&text, Path::new("t.conf")).unwrap_err().contains("mime.types\" failed"));
    let (built, notes) = analyzed_in_as(&format!("events {{ }} {text}"), Path::new("t.conf"), &dir, &Accounts(true));
    let config = built.unwrap();
    assert_eq!(config.servers[0].listen.iter().map(|a| twinx_engine::listen::shown(&crate::host::Os, "site.invalid:443", &(*a).into())).collect::<Vec<_>>(), ["site.invalid:443"]);
    assert!(!dir.exists(), "nothing is created");
    let notes: Vec<String> = notes.iter().map(|n| n.to_string()).collect();
    assert_eq!(notes, [
        format!("t.conf:5: include \"{d}/mime.types\" not read: open() \"{d}/mime.types\" failed (2: No such file or directory)"),
        "t.conf:7: host \"app.invalid\" not resolved".into(),
        "t.conf:6: host \"resolver.invalid\" not resolved".into(),
        format!("t.conf:10: ssl_certificate \"{d}/tls/site.crt\" not loaded"),
        format!("t.conf:11: ssl_certificate_key \"{d}/tls/site.key\" not loaded"),
        "t.conf:12: unknown log format \"main\", read as \"combined\"".into(),
        "t.conf:9: host \"site.invalid\" not resolved".into(),
        "t.conf:14: host \"api.invalid\" not resolved".into(),
        format!("t.conf:14: proxy_ssl_trusted_certificate \"{d}/tls/ca.crt\" not loaded"),
    ]);
}
