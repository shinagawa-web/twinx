use super::*;
use crate::vars::Render;

#[test]
fn names_of_captures() {
    assert_eq!(capture_names("^/(?<a>x)(?P<b_1>y)(?<=z)(?<1c>w)(?<d"), ["a", "b_1"]);
}

#[test]
fn wildcards_and_empty_strings_as_nginx_takes_them() {
    for name in ["www.*.com", "www.example.*com", "a.*.*", "*.example.*", "a*"] {
        assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).unwrap_err().starts_with(&format!("invalid server name or wildcard \"{name}\"")), "{name}");
    }
    for name in [".example.*", "www.example.*", "*.example.com", ".example.com", "www.example.com.", "~^a*$"] {
        assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).is_ok(), "{name}");
    }
    for (args, value) in [(&["($arg_a", "=", "", ")"][..], ""), (&["(", "$arg_a", "!=", "x", ")"][..], "x"), (&["($arg_a", "=", "x)"][..], "x")] {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        assert!(matches!(condition(&Default::default(), &args), Ok(Condition::Equal(_, v, _)) if v.0.iter().map(|p| match p { Part::Text(t) => t.as_str(), _ => "?" }).collect::<String>() == value), "{args:?}");
    }
    assert!(condition(&Default::default(), &["($arg_a".to_string(), "=)".to_string()]).is_err());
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
    let r = rewrite(&Default::default(), &["^/a".into(), "http://e/?".into(), "permanent".into()]).unwrap();
    assert_eq!((r.status, r.add_args, r.regex.is_match("/ab")), (301, false, true));
    let r = rewrite(&Default::default(), &["^".into(), "/x".into(), "redirect".into()]).unwrap();
    assert_eq!((r.status, r.add_args), (302, true));
    let r = rewrite(&Default::default(), &["^".into(), "/x".into()]).unwrap();
    assert_eq!((r.redirect, r.flag), (false, Flag::Next));
    assert_eq!(rewrite(&Default::default(), &["^".into(), "/x".into(), "last".into()]).unwrap().flag, Flag::Last);
    assert_eq!(rewrite(&Default::default(), &["^".into(), "http://e/".into(), "x".into()]).unwrap_err(), "invalid parameter \"x\"");
    assert!(rewrite(&Default::default(), &["(".into(), "http://e/".into()]).is_err());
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
