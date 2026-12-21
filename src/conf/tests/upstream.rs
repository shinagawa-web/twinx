use super::*;

#[test]
fn implicit_upstreams() {
    let conf = build_text("http { server { listen 127.0.0.1:8080; location /a { proxy_pass http://$arg_h/; } location /b { proxy_pass http://LocalHost:8081/b; } location /c { proxy_pass http://localhost:8081/c; } } }").unwrap();
    let proxy = |i: usize| conf.servers[0].locations[i].level.proxy.clone().unwrap();
    assert!(Arc::ptr_eq(&proxy(1).upstream, &proxy(2).upstream));
    assert!(Arc::ptr_eq(&proxy(0).implicit.lock().unwrap()["localhost:8081"], &proxy(1).upstream));
    assert!(build_text("http { server { location / { proxy_pass http://no-such-host.invalid; } } }").unwrap_err().starts_with("host not found in upstream \"no-such-host.invalid\""));
}

#[test]
fn locations_and_peers() {
    let p = peer(&crate::host::Os, &["127.0.0.1:1".into(), "max_fails=3".into(), "fail_timeout=5s".into()], false).unwrap();
    assert_eq!((p.max_fails, p.fail_timeout, p.weight, p.backup), (3, 5, 1, false));
    let with = |a: &str| peer(&crate::host::Os, &["127.0.0.1:1".into(), a.into()], false);
    for (value, secs) in [("0", 0), ("7", 7), ("5m", 300), ("1h", 3600), ("1d", 86_400), ("1m30s", 90), ("1m30", 90), ("9223372036854775807", i64::MAX as u64)] {
        assert_eq!(with(&format!("fail_timeout={value}")).unwrap().fail_timeout, secs, "{value}");
    }
    for a in ["fail_timeout=", "fail_timeout=s", "fail_timeout=5ss", "fail_timeout=5ms", "fail_timeout=30s1m", "fail_timeout=1m1m", "fail_timeout=-1", "fail_timeout=9223372036854775808", "fail_timeout=213503982334602d", "weight=5s", "max_fails=3s", "max_conns=2s"] {
        assert_eq!(with(a).unwrap_err(), format!("invalid parameter \"{a}\""));
    }
    assert!(peer(&crate::host::Os, &["127.0.0.1:1".into(), "down".into()], false).unwrap().down);
    let drained = |args: &[&str]| peer(&crate::host::Os, &args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), false).map(|p| (p.down, p.drain));
    assert_eq!((drained(&["127.0.0.1:1", "drain"]), drained(&["127.0.0.1:1", "drain", "down"]), drained(&["127.0.0.1:1", "down", "drain"])), (Ok((true, true)), Ok((true, false)), Ok((true, true))));
    assert_eq!(drained(&["127.0.0.1:1", "drain=1"]), Err("invalid parameter \"drain=1\"".into()));
    assert_eq!(peer(&crate::host::Os, &["127.0.0.1:1".into(), "up".into()], false).unwrap_err(), "invalid parameter \"up\"");
    assert_eq!(peer(&crate::host::Os, &["127.0.0.1:1".into(), "max_conns=2".into()], false).unwrap().max_conns, 2);
    assert_eq!(peer(&crate::host::Os, &["unix:/a.sock".into()], false).unwrap().addr.to_string(), "unix:/a.sock");
    let c = build_text("http { server { location /a { proxy_pass http://unix:/a.sock; } location /b { proxy_pass http://unix:/b.sock:/u/; } } }").unwrap();
    let p = |i: usize| c.servers[0].locations[i].level.proxy.clone().unwrap();
    assert_eq!((p(0).host.as_str(), p(0).uri.clone(), p(0).upstream.peers[0].addr.to_string()), ("localhost", None, "unix:/a.sock".into()));
    assert_eq!((p(1).uri.as_deref(), p(1).upstream.peers[0].addr.to_string()), (Some("/u/"), "unix:/b.sock".into()));
    assert!(build_text("http { server { location / { proxy_pass $arg_u; } } }").unwrap().servers[0].locations[0].level.proxy.as_ref().unwrap().url.is_some());
}

#[test]
fn upstream_keepalive_settings() {
    let keepalive = |block: &str| {
        let c = build_text(&format!("http {{ upstream u {{ server 127.0.0.1:8081; {block} }} server {{ location / {{ proxy_pass http://u; }} }} }}"))?;
        let up = c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.clone();
        assert_eq!(up.peers.len(), 1);
        Ok::<_, String>(up.keepalive.clone())
    };
    let (requests, time, timeout) = (1000, Duration::from_secs(3600), Duration::from_secs(60));
    assert_eq!(keepalive(""), Ok(Some(Keepalive { max: 32, local: true, requests, time, timeout })));
    assert_eq!(keepalive("keepalive 0;"), Ok(None));
    assert_eq!(keepalive("keepalive 5;"), Ok(Some(Keepalive { max: 5, local: false, requests, time, timeout })));
    assert_eq!(keepalive("keepalive 5 local;"), Ok(Some(Keepalive { max: 5, local: true, requests, time, timeout })));
    let set = Keepalive { requests: 2, time: Duration::from_secs(60), timeout: Duration::from_millis(500), ..Keepalive::default() };
    assert_eq!(keepalive("keepalive_requests 2; keepalive_time 1m; keepalive_timeout 500ms;"), Ok(Some(set)));
    for (block, error) in [
        ("keepalive x;", "invalid value \"x\" in \"keepalive\" directive"),
        ("keepalive -1;", "invalid value \"-1\" in \"keepalive\" directive"),
        ("keepalive 5 x;", "invalid parameter \"x\""),
        ("keepalive 5; keepalive 5;", "\"keepalive\" directive is duplicate"),
        ("keepalive_requests 2; keepalive_requests 2;", "\"keepalive_requests\" directive is duplicate"),
        ("keepalive_time 1s; keepalive_time 1s;", "\"keepalive_time\" directive is duplicate"),
        ("keepalive_timeout 1s; keepalive_timeout 1s;", "\"keepalive_timeout\" directive is duplicate"),
        ("keepalive_requests x;", "\"keepalive_requests\" directive invalid number"),
        ("keepalive_time x;", "\"keepalive_time\" directive invalid value"),
        ("keepalive_timeout x;", "\"keepalive_timeout\" directive invalid value"),
    ] {
        assert_eq!(keepalive(block), Err(format!("{error} in t.conf:1")));
    }
    let c = build_text("http { server { location / { proxy_pass http://127.0.0.1:8081; } } }").unwrap();
    assert_eq!(c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.keepalive, None);
}

#[test]
fn balancing_methods() {
    let up = |block: &str| {
        let c = build_text(&format!("http {{ upstream u {{ server 127.0.0.1:8081; {block} }} server {{ location / {{ proxy_pass http://u; }} }} }}")).unwrap();
        let up = c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.clone();
        (up.balance.clone(), up.keepalive.is_some())
    };
    assert_eq!(up("keepalive 0;"), (Balance::RoundRobin, false));
    assert_eq!(up("ip_hash; keepalive 2;"), (Balance::IpHash, true));
    assert_eq!(up("least_conn; keepalive 2;"), (Balance::LeastConn, true));
    assert_eq!(up("keepalive 2; ip_hash;"), (Balance::IpHash, true));
    assert_eq!(up("ip_hash; least_conn; keepalive 0;"), (Balance::LeastConn, false));
    assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; ip_hash x; } }").unwrap_err(), "invalid number of arguments in \"ip_hash\" directive in t.conf:1");
    assert!(build_text("http { ip_hash; }").is_err());
    assert_eq!(up("hash $arg_a; ip_hash; hash $uri; keepalive 0;"), (Balance::Hash(Template::parse("$uri").unwrap()), false));
    let Balance::Consistent(key, points) = up("hash $arg_v consistent; server 127.0.0.1:8082 weight=2; keepalive 1;").0 else { panic!() };
    assert_eq!((key, points.len(), points.iter().filter(|p| p.1 == 1).count()), (Template::parse("$arg_v").unwrap(), 480, 320));
    assert!(build_text("http { upstream u { server 127.0.0.1:1 backup; server 127.0.0.1:2; hash $uri; } }").is_ok());
    assert_eq!(build_text("http { upstream u { hash $uri; server 127.0.0.1:1; server 127.0.0.1:2 backup; } }").unwrap_err(), "balancing method does not support parameter \"backup\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { hash $uri x; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
    assert_eq!(up("random; keepalive 1;"), (Balance::Random(false), true));
    assert_eq!(up("random two least_conn;").0, Balance::Random(true));
    assert_eq!(up("random two; ip_hash;").0, Balance::IpHash);
    assert_eq!(build_text("http { upstream u { random three; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"three\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { random two x; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { random; server 127.0.0.1:1; server 127.0.0.1:2 backup; } }").unwrap_err(), "balancing method does not support parameter \"backup\" in t.conf:1");
    assert_eq!(up("zone z 1m;").0, Balance::RoundRobin);
    assert_eq!(build_text("http { upstream u { zone z 1k; server 127.0.0.1:1; } }").unwrap_err(), "zone \"z\" is too small in t.conf:1");
    assert_eq!(build_text("http { upstream u { zone \"\" 64k; server 127.0.0.1:1; } }").unwrap_err(), "invalid zone name \"\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { server 127.0.0.1:99999; } }").unwrap_err(), "invalid port in upstream \"127.0.0.1:99999\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { zone z x; server 127.0.0.1:1; } }").unwrap_err(), "invalid zone size \"x\" in t.conf:1");
    assert_eq!(build_text("http { upstream u { zone z 1m; server 127.0.0.1:1; } upstream v { zone z 2m; server 127.0.0.1:1; } }").unwrap_err(), "the size 2097152 of shared memory zone \"z\" conflicts with already declared size 1048576 in t.conf:1");
}

#[test]
fn servers_resolved_at_run_time() {
    let up = |text: &str| build_text(text).map(|c| c.upstreams.into_iter().next().unwrap());
    let u = up("http { resolver 127.0.0.1:5353; upstream u { zone z 1m; server 127.0.0.1:1; server example.net:8080 resolve max_fails=0 weight=2; server example.org service=http resolve; } }").unwrap();
    assert_eq!(u.peers.iter().map(|p| &*p.name).collect::<Vec<_>>(), ["127.0.0.1:1"]);
    let found: Vec<_> = u.resolving.iter().map(|r| (r.host.as_str(), r.port, r.service.as_deref(), &*r.peer.name, r.peer.weight, r.peer.max_fails)).collect();
    assert_eq!(found, [("example.net", 8080, None, "example.net:8080", 2, 0), ("example.org", 0, Some("_http._tcp.example.org"), "example.org", 1, 1)]);
    assert_eq!(u.resolver.as_ref().unwrap().1, Duration::from_secs(30));
    let own = up("http { resolver 127.0.0.1:5353; resolver_timeout 5s; upstream u { zone z 1m; server example.net:80 resolve; resolver 127.0.0.1:5354; resolver_timeout 2s; } }").unwrap();
    assert_eq!(own.resolver.as_ref().unwrap().1, Duration::from_secs(2));
    let c = build_text("http { resolver 127.0.0.1:5353; upstream u { zone z 1m; server a.net resolve service=http; } upstream u2 { zone z2 1m; server a.net:80 resolve; } upstream u3 { zone z3 1m; server a.net:80 resolve; resolver 127.0.0.1:5353; } }").unwrap();
    let resolver = |name: &str| c.upstreams.iter().find(|u| u.name == name).unwrap().resolver.as_ref().unwrap().0.clone();
    assert!(Arc::ptr_eq(&resolver("u"), &resolver("u2")) && !Arc::ptr_eq(&resolver("u"), &resolver("u3")));
    assert!(up("http { upstream u { server 127.0.0.1:1 resolve; } }").unwrap().resolving.is_empty());
    let err = |text: &str| up(text).unwrap_err();
    assert_eq!(err("http { resolver 127.0.0.1; upstream u { server example.net:80 resolve; } }"), "resolving names at run time requires upstream \"u\" in t.conf:1 to be in shared memory");
    assert_eq!(err("http { upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
    assert_eq!(err("http {\nresolver 127.0.0.1;\nupstream u {\nserver example.net:80 resolve;\n}\n}"), "resolving names at run time requires upstream \"u\" in t.conf:3 to be in shared memory");
    assert_eq!(err("http {\nupstream u {\nzone z 1m;\nserver example.net:80 resolve;\n}\n}"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:2");
    assert_eq!(err("http { resolver off; upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
    assert_eq!(err("http { upstream u { zone z 1m; server example.net resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
    assert_eq!(err("http { upstream u { zone z 1m; server example.net service=http; } }"), "service upstream \"example.net\" requires \"resolve\" parameter in t.conf:1");
    assert_eq!(err("http { upstream u { zone z 1m; server example.net:80 service=http resolve; } }"), "service upstream \"example.net:80\" may not have port in t.conf:1");
    assert_eq!(err("http { upstream u { zone z; server 127.0.0.1:1; } }"), "zero size shared memory zone \"z\"");
    assert!(build_text("http { upstream u { hash $nope; hash $uri; server 127.0.0.1:1; } }").unwrap_err().starts_with("unknown \"nope\" variable"));
    assert!(build_text("http { upstream u { hash $later; server 127.0.0.1:1; } server { set $later 1; } }").is_ok());
    let c = build_text("http { upstream u { server 127.0.0.1:1 route=a; server 127.0.0.1:2; sticky route $later $arg_r; } server { set $later 1; location / { proxy_pass http://u; } } }").unwrap();
    let up = &c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream;
    assert_eq!((up.peers[0].route.as_deref(), up.peers[1].route.as_deref(), up.sticky_route.len()), (Some("a"), None, 2));
    assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky cookie s; sticky cookie t; } }").unwrap_err(), "\"sticky\" directive is duplicate in t.conf:1");
    assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky cookie s foo; } }").unwrap_err(), "unknown parameter \"foo\" in t.conf:1");
    let c = build_text("http { upstream u { server 127.0.0.1:1; sticky cookie srv expires=max; } }").unwrap();
    assert_eq!(c.upstreams.iter().find(|u| u.name == "u").unwrap().sticky_cookie.as_ref().map(|s| s.name.as_str()), Some("srv"));
    let c = build_text("http { upstream u { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=z:1m timeout=2 header; } }").unwrap();
    let learn = c.upstreams.iter().find(|u| u.name == "u").unwrap().sticky_learn.clone().unwrap();
    assert_eq!((learn.plain.zone.clone(), learn.plain.timeout, learn.plain.header, learn.memory.get().is_some()), (("z".to_string(), 1 << 20), 2000, true, true));
    assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky other x; } }").unwrap_err(), "unknown parameter \"other\" in t.conf:1");
    let twice = "http { upstream u { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=y:1m; } upstream v { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=y:1m; } }";
    assert_eq!(build_text(twice).unwrap_err(), "sticky zone \"y\" is already used in upstream \"u\" in t.conf:1");
}

#[test]
fn a_second_balancing_method_in_one_upstream_is_warned_about_as_nginx_does() {
    let warned = |block: &str| build_text(&format!("http {{ upstream u {{ server 127.0.0.1:1;\n{block} }} }}")).unwrap().warnings;
    assert!(warned("hash $uri; keepalive 2; zone z 1m;").is_empty());
    assert_eq!(warned("ip_hash;\nleast_conn;\nrandom;\nhash $uri;"), ["load balancing method redefined in t.conf:3", "load balancing method redefined in t.conf:4", "load balancing method redefined in t.conf:5"]);
    assert_eq!(warned("sticky cookie srv_id;\nhash $uri;"), ["load balancing method redefined in t.conf:3"]);
    let c = build_text("stream { upstream u { server 127.0.0.1:1; hash $remote_addr;\nleast_conn;\nrandom; } server { listen 9000; proxy_pass u; } }").unwrap();
    assert_eq!(c.warnings, ["load balancing method redefined in t.conf:2", "load balancing method redefined in t.conf:3"]);
}

#[test]
fn every_mode_of_sticky_is_implemented() {
    let (built, notes) = analyzed("http { upstream u { server 127.0.0.1:1 route=a; sticky learn create=$cookie_a lookup=$cookie_b zone=z:1m; } upstream v { server 127.0.0.1:1 route=a; sticky route $arg_r; } }");
    assert!(built.is_ok(), "{built:?}");
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn resolver_timeout_millis() {
    let up = |text: &str| build_text(text).map(|c| c.upstreams.into_iter().next().unwrap());
    let u = up("http { resolver 127.0.0.1:5353; resolver_timeout 200ms; upstream u { zone z 1m; server example.net:80 resolve; } }").unwrap();
    assert_eq!(u.resolver.as_ref().unwrap().1, Duration::from_millis(200));
    let own = up("http { resolver 127.0.0.1:5353; upstream u { zone z 1m; server example.net:80 resolve; resolver 127.0.0.1:5354; resolver_timeout 200ms; } }").unwrap();
    assert_eq!(own.resolver.as_ref().unwrap().1, Duration::from_millis(200));
}

#[test]
fn an_http_upstream_block_is_read_into_plain_data() {
    use crate::conf::upstream::http_upstream;
    let block = parse("upstream u {\nzone z 1m;\nleast_conn;\nkeepalive 4;\nserver 127.0.0.1:8081 weight=2;\nserver 127.0.0.1:8082 backup;\nserver example.net:80 resolve;\n}", Path::new("t.conf")).unwrap();
    let plain = http_upstream(&crate::host::Os, &block[0], &mut crate::config::Notes::default(), false).unwrap();
    assert_eq!(plain.name, "u");
    assert_eq!(plain.peers.iter().map(|p| (p.addr.to_string(), p.weight, p.backup)).collect::<Vec<_>>(), [("127.0.0.1:8081".to_string(), 2, false), ("127.0.0.1:8082".to_string(), 1, true)]);
    assert_eq!(plain.resolving.iter().map(|(r, at)| (r.host.as_str(), r.port, at.as_str())).collect::<Vec<_>>(), [("example.net", 80, "t.conf:7")]);
    assert_eq!(plain.keepalive.as_ref().map(|k| k.max), Some(4));
    assert_eq!(plain.balance, Balance::LeastConn);
    assert_eq!(plain.zones, [("z".to_string(), 1 << 20, "t.conf:2".to_string())]);
    let mut before = Upstream::new(plain.peers.clone());
    (before.name, before.keepalive, before.balance) = ("u".into(), plain.keepalive.clone(), Balance::LeastConn);
    before.resolving = plain.resolving.iter().map(|(r, _)| r.clone()).collect();
    assert_eq!(format!("{:?}", crate::conf::upstream_build::built(plain, &Default::default())), format!("{before:?}"));
    let empty = parse("upstream u {\nzone z;\n}", Path::new("t.conf")).unwrap();
    assert_eq!(http_upstream(&crate::host::Os, &empty[0], &mut crate::config::Notes::default(), false).unwrap_err(), "no servers are inside upstream in t.conf:3");
    let small = parse("upstream u {\nserver 127.0.0.1:1;\nzone z 1k;\n}", Path::new("t.conf")).unwrap();
    assert_eq!(http_upstream(&crate::host::Os, &small[0], &mut crate::config::Notes::default(), false).unwrap_err(), "zone \"z\" is too small in t.conf:3");
}

#[test]
fn sticky_and_hash_are_read_into_plain_data() {
    use crate::conf::upstream::{apply_hash, apply_sticky, http_upstream};
    let block = parse("upstream u {\nserver 127.0.0.1:8081;\nserver 127.0.0.1:8082 weight=3;\nhash $request_uri consistent;\nsticky cookie srv expires=max;\n}", Path::new("t.conf")).unwrap();
    let plain = http_upstream(&crate::host::Os, &block[0], &mut crate::config::Notes::default(), false).unwrap();
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(plain.hash, [(args(&["$request_uri", "consistent"]), "t.conf:4".to_string(), true)]);
    assert_eq!(plain.sticky, [(args(&["cookie", "srv", "expires=max"]), "t.conf:5".to_string())]);
    let names = crate::vars::Names::default();
    let mut applied = plain.clone();
    apply_sticky(&crate::host::Os, &mut applied, &names, &plain.sticky[0].0, &plain.sticky[0].1).unwrap();
    apply_hash(&crate::host::Os, &mut applied, &names, &plain.hash[0].0, &plain.hash[0].1, plain.hash[0].2).unwrap();
    let built = crate::conf::upstream_build::built(applied, &Default::default());
    let mut before = Upstream::new(plain.peers.clone());
    (before.name, before.keepalive) = ("u".into(), plain.keepalive.clone());
    before.sticky_cookie = Some(crate::upstream::StickyCookie::parse(&names, &args(&["srv", "expires=max"])).unwrap());
    let points = crate::stream_proxy::chash_points(before.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, p.weight as u64))).unwrap();
    before.balance = Balance::Consistent(Template::parse_in(&names, "$request_uri").unwrap(), points);
    assert_eq!(format!("{built:?}"), format!("{before:?}"));
}

struct LargePages;

impl Host for LargePages {
    fn root(&self) -> bool { crate::host::Os.root() }
    fn cpus(&self) -> usize { crate::host::Os.cpus() }
    fn page_size(&self) -> u64 { 1 << 20 }
    fn cacheline(&self) -> u64 { crate::host::Os.cacheline() }
    fn hostname(&self) -> Option<String> { crate::host::Os.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { crate::host::Os.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { crate::host::Os.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { crate::host::Os.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { crate::host::Os.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { crate::host::Os.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { &crate::disk::Disk }
}

const LEARN: &str = "events { }\nhttp {\nupstream u {\nserver 127.0.0.1:8081;\nsticky learn create=$cookie_a lookup=$cookie_b zone=d10c_learn:8191k timeout=2 header;\n}\n}";

#[test]
fn sticky_learn_is_read_into_plain_parameters_and_its_memory_is_filled_after_the_build() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse(LEARN, Path::new("t.conf")).unwrap();
    let read = |notes: Option<&mut Vec<crate::config::Note>>| super::super::read(&main, &dir, &crate::host::Os, notes).unwrap_or_else(|r| panic!("{}", r.error));
    let template = |t: &str| Template::parse_in(&crate::vars::Names::default(), t).unwrap();
    let expected = crate::upstream::LearnPlain { lookup: vec![template("$cookie_b")], create: vec![template("$cookie_a")], zone: ("d10c_learn".into(), 8191 << 10), timeout: 2000, header: true };
    let memory = |read: super::super::Read| {
        let Ok(config) = super::super::build_read(read, &Default::default()) else { panic!("the group is refused") };
        let learn = config.upstreams[0].sticky_learn.clone().unwrap();
        assert_eq!(learn.plain, expected);
        learn.memory.get().copied()
    };
    let (first, second, analyzed) = (read(None), read(None), read(Some(&mut Vec::new())));
    for r in [&first, &second, &analyzed] { assert_eq!(r.upstreams["u"].sticky_learn.as_ref(), Some(&expected)) }
    assert!(std::ptr::eq(memory(first).unwrap(), memory(second).unwrap()));
    assert!(memory(analyzed).is_none());
}

#[test]
fn the_smallest_sticky_learn_zone_follows_the_page_size_of_the_host() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let built = |text: &str, host: &dyn Host| build_with(&parse(text, Path::new("t.conf")).unwrap(), &dir, host).map(|_| ());
    assert_eq!(built(LEARN, &LargePages), Err("\"sticky\" directive zone is too small in t.conf:5".to_string()));
    assert_eq!(built(LEARN, &crate::host::Os), Ok(()));
    assert_eq!(built(&LEARN.replace("8191k", "8m"), &LargePages), Ok(()));
}

#[test]
fn upstream_names_ignore_case_and_refuse_ports() {
    let conf = build_text("http { upstream Upstream-X.invalid { server 127.0.0.1:8081; } server { listen 127.0.0.1:8080; location / { proxy_pass http://UPSTREAM-x.invalid/; } } }").unwrap();
    assert!(matches!(conf.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.peers[0].addr, Addr::Inet(a) if a.port() == 8081));
    let err = |t: &str| build_text(t).unwrap_err();
    assert_eq!(err("http { upstream u { server 127.0.0.1:8081; }\nserver { location / {\nproxy_pass http://U:80; } } }"), "upstream \"U\" may not have port 80 in t.conf:3");
    assert_eq!(err("http { server { location / {\nproxy_pass http://u:8080/x; } }\nupstream u { server 127.0.0.1:8081; } }"), "upstream \"u\" may not have port 8080 in t.conf:2");
    for (pass, port) in [("fastcgi_pass u:9000", 9000), ("grpc_pass grpc://u:50051", 50051), ("uwsgi_pass u:9001", 9001), ("scgi_pass u:9002", 9002), ("memcached_pass u:11211", 11211)] {
        assert_eq!(err(&format!("http {{ upstream u {{ server 127.0.0.1:8081; }} server {{ location / {{ {pass}; }} }} }}")), format!("upstream \"u\" may not have port {port} in t.conf:1"));
    }
    assert_eq!(err("stream { upstream u { server 127.0.0.1:1; }\nserver { listen 127.0.0.1:9000;\nproxy_pass U:81; } }"), "upstream \"U\" may not have port 81 in t.conf:3");
}

#[test]
fn a_port_refused_before_the_upstream_names_the_block_as_written() {
    let err = |t: &str| build_text(t).unwrap_err();
    assert_eq!(err("http { server { location / {\nproxy_pass http://U:8080/x; } }\nupstream u { server 127.0.0.1:8081; } }"), "upstream \"u\" may not have port 8080 in t.conf:2");
    assert_eq!(err("http { upstream u { server 127.0.0.1:8081; }\nserver { location / {\nfastcgi_pass U:9000; } } }"), "upstream \"U\" may not have port 9000 in t.conf:3");
    assert_eq!(err("stream { server { listen 127.0.0.1:9000;\nproxy_pass U:81; }\nupstream u { server 127.0.0.1:1; } }"), "upstream \"u\" may not have port 81 in t.conf:2");
}
