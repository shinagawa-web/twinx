use super::*;
use crate::conf::build::{Build, Levels};

type Plain = LevelOf<kind::Plain>;

fn inner(op: &Op) -> (&[Op], &Arc<Level>) {
    match op { Op::If(_, body, level, _) => (body, level), op => panic!("{op:?}") }
}

#[test]
fn a_plain_level_becomes_a_runtime_level() {
    let types = Arc::new(HashMap::from([("html".to_string(), "text/html".to_string())]));
    let written = |value: &str| Written { value: value.into(), at: "t.conf:1".into() };
    let when = || Condition::Var(Template::parse("$arg_x").unwrap());
    let nested = Arc::new(Plain { proxy_id: Some(3), types: Some(Arc::clone(&types)), ..Default::default() });
    let shared = Arc::new(Plain { limit_req_id: Some(4), limit_except: Some((vec!["GET".into()], Arc::clone(&nested), written("GET"))), ..Default::default() });
    let own = Arc::new(Plain { script: vec![OpOf::If(when(), Vec::new(), Arc::clone(&nested), written("nested"))], ..Default::default() });
    let to = |id| SslToOf::<kind::Plain> { session_reuse: true, verify_depth: 3, ciphers: Some("HIGH".into()), certificate_cache_id: Some(id), tls_id: Some(id), ..Default::default() };
    let sessions = crate::conf::ssl::SessionOptions { zone: Some("Z".into()), timeout: 7, ..Default::default() };
    let plain = Plain {
        gzip: true,
        gzip_buffers: (4, 8192),
        ssl_sessions: sessions.clone(),
        access_log_id: Some(1),
        resolver_id: Some(2),
        proxy_cache_name: Some((5, "C".into())),
        types: Some(Arc::clone(&types)),
        proxy_ssl: to(8),
        grpc_ssl: to(9),
        auth_request_set: vec![OpOf::Set("who".into(), Template::parse("$uri").unwrap())],
        script: vec![
            OpOf::Break,
            OpOf::If(when(), vec![OpOf::Return(204, Template::default(), "t.conf:2".into()), OpOf::If(when(), Vec::new(), Arc::clone(&shared), written("b"))], Arc::clone(&shared), written("a")),
            OpOf::If(when(), Vec::new(), own, written("c")),
        ],
        limit_except: Some((vec!["PUT".into()], Arc::clone(&shared), written("PUT"))),
        ..Default::default()
    };
    drop((nested, shared));
    let level: Level = plain.build(&mut Levels::default());

    assert_eq!((level.gzip, level.gzip_buffers, &level.ssl_sessions), (true, (4, 8192), &sessions));
    assert_eq!((level.access_log_id, level.resolver_id, level.proxy_cache_name.clone()), (Some(1), Some(2), Some((5, "C".to_string()))));
    assert!(level.access_log.is_empty() && level.limit_req.is_empty() && level.resolver.is_none() && level.proxy.is_none() && level.proxy_cache.is_none() && level.ssl_certificate_cache.is_none());
    for (to, id) in [(&level.proxy_ssl, 8), (&level.grpc_ssl, 9)] {
        assert_eq!((to.session_reuse, to.verify_depth, to.ciphers.as_deref(), to.certificate_cache_id, to.tls_id), (true, 3, Some("HIGH"), Some(id), Some(id)));
        assert!(to.certificate_cache.is_none() && to.tls.is_none());
    }
    assert!(matches!(&level.auth_request_set[..], [Op::Set(name, _)] if name == "who"));
    assert!(matches!(&level.script[..], [Op::Break, Op::If(.., a), Op::If(.., c)] if a.value == "a" && c.value == "c"));

    let (body, first) = inner(&level.script[1]);
    assert!(matches!(&body[0], Op::Return(204, _, at) if at == "t.conf:2"));
    let (methods, limited, put) = level.limit_except.as_ref().unwrap();
    assert_eq!((methods.as_slice(), put.value.as_str(), first.limit_req_id), (&["PUT".to_string()][..], "PUT", Some(4)));
    assert!(Arc::ptr_eq(first, inner(&body[1]).1) && Arc::ptr_eq(first, limited));
    let own = inner(&level.script[2]).1;
    let nested = &first.limit_except.as_ref().unwrap().1;
    assert!(!Arc::ptr_eq(first, own) && Arc::ptr_eq(nested, inner(&own.script[0]).1));
    assert_eq!(nested.proxy_id, Some(3));
    assert!(Arc::ptr_eq(nested.types.as_ref().unwrap(), &types) && Arc::ptr_eq(level.types.as_ref().unwrap(), &types));
}
