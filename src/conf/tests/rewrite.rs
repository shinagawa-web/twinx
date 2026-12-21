use super::*;
use crate::vars::Render;

#[test]
fn wildcards_and_empty_strings_as_nginx_takes_them() {
    for name in ["www.*.com", "www.example.*com", "a.*.*", "*.example.*", "a*"] {
        assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).is_ok(), "{name}");
        let shared = format!("http {{ server {{ listen 127.0.0.1:8080; server_name a; }} server {{ listen 127.0.0.1:8080; server_name {name}; }} }}");
        assert_eq!(build_text(&shared).unwrap_err(), format!("invalid server name or wildcard \"{name}\" on 127.0.0.1:8080"), "{name}");
    }
    for name in [".example.*", "www.example.*", "*.example.com", ".example.com", "www.example.com.", "~^a*$"] {
        assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).is_ok(), "{name}");
    }
}

#[test]
fn return_with_a_url_alone() {
    let c = build_text("http { server { location /a { return http://e/$uri; } location /b { return https://e; } } }").unwrap();
    let ret: Vec<_> = c.servers[0].locations.iter().map(|l| return_code(&l.level)).collect();
    assert_eq!(ret, [302, 302]);
    assert!(build_text("http { server { location /a { return http://; } } }").unwrap_err().starts_with("invalid return code \"http://\""));
}

#[test]
fn post_action_inherits_and_turns_off() {
    let c = build_text("http { post_action /p; server { location /a { } location /b { post_action off; } location /c { post_action @n; } } }").unwrap();
    let actions: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.post_action.as_deref()).collect();
    assert_eq!(actions, [Some("/p"), None, Some("@n")]);
}

#[test]
fn rewrites() {
    let c = build_text("http { server { rewrite ^/s http://s/; set $a 1; location / { rewrite ^/l http://l/; if ($a) { set $a 2; } break; return 204; } } }").unwrap();
    assert!(matches!(c.servers[0].level.script[..], [Op::Rewrite(_), Op::Set(..)]));
    let ops = &c.servers[0].locations[0].level.script;
    assert!(matches!(&ops[..], [Op::Rewrite(_), Op::If(_, body, ..), Op::Break, Op::Return(204, ..)] if matches!(body[..], [Op::Set(..)])));
    assert_eq!(build_text("http { server { break 1; } }").unwrap_err(), "invalid number of arguments in \"break\" directive in t.conf:1");
}

#[test]
fn core_answer_directives() {
    let c = build_text("http { lingering_time 2s; server { lingering_timeout 500ms; keepalive_min_timeout 30s; location / { msie_padding off; recursive_error_pages on; } } }").unwrap();
    let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
    assert_eq!((server.lingering_time, server.lingering_timeout, server.keepalive_min_timeout), (Duration::from_secs(2), Duration::from_millis(500), Duration::from_secs(30)));
    assert_eq!((server.msie_padding, server.recursive_error_pages, location.msie_padding, location.recursive_error_pages), (true, false, false, true));
    let d = build_text("http { server { } }").unwrap();
    assert_eq!((d.servers[0].level.lingering_time, d.servers[0].level.lingering_timeout, d.servers[0].level.keepalive_min_timeout), (Duration::from_secs(30), Duration::from_secs(5), Duration::ZERO));
}

#[test]
fn map_and_split_variables_resolve_in_later_directives_across_a_reload() {
    let text = |v: &str| format!("http {{ map $uri $read_map {{ default m{v}; }} split_clients $uri $read_split {{ * s{v}; }} server {{ location / {{ return 200 $read_map$read_split; }} }} }}");
    let body = |c: &Config| c.servers[0].locations[0].level.script.iter().find_map(|s| if let Op::Return(_, t, _) = s { Some(t.render(&crate::vars::tests::request(), &crate::vars::Sent::default())) } else { None }).unwrap();
    let first = build_text(&text("1")).unwrap();
    assert_eq!(body(&first), "m1s1");
    let second = build_text(&text("2")).unwrap();
    assert_eq!((body(&first), body(&second)), ("m1s1".to_string(), "m2s2".to_string()));
    assert_eq!(Template::parse_named(&second.servers[0].tables.names, "$read_map$read_split").unwrap().render(&crate::vars::tests::request(), &crate::vars::Sent::default()), "m2s2");
    assert!(build_text("http { server { location / { return 200 $read_missing_map; } } }").unwrap_err().starts_with("unknown \"read_missing_map\" variable"));
}

#[test]
fn variable_names_are_read_in_any_case() {
    let r = crate::vars::tests::request();
    let body = |http: &str, server: &str, text: &str| build_text(&format!("http {{ {http} server {{ {server} return 200 \"{text}\"; }} }}")).map(|c| c.servers[0].level.script.iter().find_map(|s| if let Op::Return(_, t, _) = s { Some(t.render(&r, &crate::vars::Sent::default())) } else { None }).unwrap());
    assert_eq!(body("map $URI $CaseMap { default m; } geo $CaseGeo { default g; } split_clients $Uri $CaseSplit { * s; }", "", "$casemap$CASEGEO${caseSplit}").unwrap(), "mgs");
    assert_eq!(body("", "", "$URI$Request_Method"), body("", "", "$uri$request_method"));
    let c = build_text("http { server { set $CaseSet 1; set $caseset 2; location ~ ^/(?<CaseName>a) { return 200 $casename; } location /b { auth_request_set $CaseAuth 1; return 200 $CASEAUTH; } } }").unwrap();
    assert_eq!(c.servers[0].tables.set, ["caseset"]);
    assert!(c.servers[0].level.script.iter().all(|s| matches!(s, Op::Set(n, _) if n == "caseset")));
    assert!(body("", "", "$CaseNope").unwrap_err().starts_with("unknown \"casenope\" variable"));
    assert!(body("", "set $Uri 1;", "").unwrap_err().starts_with("the duplicate \"Uri\" variable"));
    assert!(build_text("http { server { return $Scheme://a/; } }").unwrap_err().starts_with("invalid return code \"$Scheme://a/\""));
    assert_eq!(build_text("stream { server { listen 9000; return $CaseNope; } }").unwrap_err(), "unknown \"casenope\" variable");
}

#[test]
fn set_names_same_on_reload_and_in_parallel() {
    let built = || build_text("http { server {\nlocation /x { set $set_twice $uri; set $set_twice $args; return 200 $set_twice; }\n} }").map(|_| ());
    let first = built();
    assert_eq!(first, Ok(()));
    assert_eq!(built(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(built)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
    assert!(build_text("http { server {\nlocation /x { set $set_twice $uri; }\n} }").unwrap().servers[0].tables.set.iter().any(|n| n == "set_twice"));
    let mut set = Vec::new();
    ["set_once", "set_once"].into_iter().for_each(|n| crate::vars::add_set(&mut set, &[], &[], n));
    assert_eq!(set, ["set_once"]);
}

#[test]
fn capture_names_same_on_reload_and_in_parallel_and_gone_without_the_regex() {
    let built = || build_text("http { server {\nserver_name ~^(?<sn_capture_once>.+)$;\nlocation /x { return 200 $sn_capture_once; }\n} }").map(|_| ());
    let first = built();
    assert_eq!(first, Ok(()));
    assert_eq!(built(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(built)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
    let without = build_text("http { server {\nlocation /x { return 200 $sn_capture_once; }\n} }").map(|_| ());
    assert!(without.unwrap_err().contains("unknown \"sn_capture_once\" variable"));
}

#[test]
fn user_names_same_on_reload_and_in_parallel_and_gone_without_the_set() {
    let built = || build_text("http { server {\nlocation /x { set $user_set_once $uri; return 200 $user_set_once; }\nlocation /y { auth_request_set $user_auth_once $uri; return 200 $user_auth_once; }\n} }").map(|_| ());
    let first = built();
    assert_eq!(first, Ok(()));
    assert_eq!(built(), first);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(built)).collect();
    for t in threads { assert_eq!(t.join().unwrap(), first); }
    for name in ["user_set_once", "user_auth_once"] {
        let without = build_text(&format!("http {{ server {{\nlocation /x {{ return 200 ${name}; }}\n}} }}")).map(|_| ());
        assert!(without.unwrap_err().contains(&format!("unknown \"{name}\" variable")));
    }
}

#[test]
fn if_and_limit_except_hold_levels_of_their_own_kind() {
    let inner: Arc<LevelOf<kind::Plain>> = Arc::default();
    let op = OpOf::If(Condition::Var(Template::default()), vec![OpOf::Break], Arc::clone(&inner), Written::default());
    let level = LevelOf::<kind::Plain> { script: vec![op], limit_except: Some((Vec::new(), Arc::clone(&inner), Written::default())), ..Default::default() };
    let copy = level.clone();
    assert!(matches!(&copy.script[..], [OpOf::If(_, body, l, _)] if matches!(body[..], [OpOf::Break]) && Arc::ptr_eq(l, &inner)));
    assert!(Arc::ptr_eq(&copy.limit_except.unwrap().1, &inner));
}

#[test]
fn script_variable_refusals_are_nginx_texts_with_the_place() {
    let refused = |d: &str| build_text(&format!("http {{ server {{ location / {{\n{d} }} }} }}")).unwrap_err();
    assert_eq!(refused("return 200 \"${uri\";"), "the closing bracket in \"uri\" variable is missing in t.conf:2");
    assert_eq!(refused("return 200 \"${Uri-x}\";"), "the closing bracket in \"Uri\" variable is missing in t.conf:2");
    assert_eq!(refused("return 200 \"a${}\";"), "invalid variable name in t.conf:2");
    assert_eq!(refused("return 200 \"a${\";"), "invalid variable name in t.conf:2");
    assert_eq!(refused("return 200 \"a$\";"), "invalid variable name in t.conf:2");
    assert_eq!(refused("set $v \"$-\";"), "invalid variable name in t.conf:2");
}
