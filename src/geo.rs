pub use twinx_engine::geo::*;
use crate::vars::{Render, Request, Sent};

pub fn cached(geo: &Geo, r: &Request, s: &Sent) -> Vec<u8> {
    let key = std::ptr::from_ref(geo) as usize;
    if let Some(v) = r.shared.geo.borrow().iter().find(|v| v.0 == key && !geo.volatile) { return crate::vars::bytes(&v.1) }
    let value = value(geo, r, s);
    if !geo.volatile { r.shared.geo.borrow_mut().push((key, value.to_string())) }
    crate::vars::bytes(value)
}

pub fn value<'a>(geo: &'a Geo, r: &Request, s: &Sent) -> &'a str {
    let found = match geo.source() {
        Some(t) => once(geo, || t.render(r, s)).and_then(|v| ip(&v)),
        None => Some(mapped(r.peer.get().ip())).filter(|a| !unix().holds(*a)),
    };
    let addr = match found {
        Some(a) => forwarded(a, &crate::vars::header(r, "x-forwarded-for").unwrap_or_default(), &geo.proxies, geo.recursive),
        None => addr(""),
    };
    geo.lookup(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(args: &[&str], text: &str) -> Result<Geo, String> {
        let block = crate::config::parse(&format!("geo {{ {text} }}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap().remove(0).block.unwrap();
        parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &block, "t:0", false).map(|g| g.1)
    }

    fn at(g: &Geo, addr: &str) -> String {
        let mut r = crate::vars::tests::request();
        r.peer = std::cell::Cell::new(std::net::SocketAddr::new(addr.parse().unwrap(), 1));
        value(g, &r, &Sent::default()).to_string()
    }

    #[test]
    fn networks() {
        let g = geo(&["$g"], "127.0.0.0/8 lo; 127.0.0.1 one; 10.0.0.0/8 ten; delete 10.0.0.0/8; ::1/128 six; 0.0.0.0/0 world;").unwrap();
        assert_eq!([at(&g, "127.0.0.1"), at(&g, "127.0.0.2"), at(&g, "10.0.0.1"), at(&g, "::1"), at(&g, "::2")], ["one", "lo", "world", "six", ""]);
        let g = geo(&["$g"], "default d; 192.0.2.0/24 t;").unwrap();
        assert_eq!([at(&g, "192.0.2.9"), at(&g, "::ffff:192.0.2.9"), at(&g, "::3")], ["t", "t", "d"]);
        assert_eq!(geo(&["$g"], "1.2.3.4/33 x;").unwrap_err(), "invalid network \"1.2.3.4/33\" in t:1");
        assert_eq!(geo(&["$g"], "a b c;").unwrap_err(), "invalid number of the geo parameters in t:1");
        assert_eq!(geo(&["g"], "").unwrap_err(), "invalid variable name \"g\" in t:0");
    }

    #[test]
    fn cached_unless_volatile() {
        let (cached, volatile) = (geo(&["$arg_ip", "$g"], "1.1.1.1 a;").unwrap(), geo(&["$arg_ip", "$g"], "volatile; 1.1.1.1 a;").unwrap());
        let mut r = crate::vars::tests::request();
        r.target = "/?ip=1.1.1.1".into();
        assert_eq!((super::cached(&cached, &r, &Sent::default()), super::cached(&volatile, &r, &Sent::default())), ("a".into(), "a".into()));
        r.target = "/?ip=2.2.2.2".into();
        assert_eq!((super::cached(&cached, &r, &Sent::default()), super::cached(&volatile, &r, &Sent::default())), ("a".into(), "".into()));
    }

    #[test]
    fn ranges() {
        let g = geo(&["$g"], "ranges; default d; 127.0.0.0-127.0.0.255 a; 127.0.0.1-127.0.0.2 b; 127.0.0.5-127.0.0.5 c; delete 127.0.0.5-127.0.0.5; delete 127.0.0.2-127.0.0.2;").unwrap();
        assert_eq!([at(&g, "127.0.0.0"), at(&g, "127.0.0.1"), at(&g, "127.0.0.2"), at(&g, "127.0.0.5"), at(&g, "127.0.0.6"), at(&g, "127.0.1.0")], ["a", "b", "b", "d", "a", "d"]);
        assert_eq!(geo(&["$g"], "ranges; 2.0.0.0-1.0.0.0 x;").unwrap_err(), "invalid range \"2.0.0.0-1.0.0.0\" in t:1");
        assert_eq!(geo(&["$g"], "ranges; 10.0.0.10-10.0.0.20 a; 10.0.0.0-10.0.0.15 b;").unwrap_err(), "range \"10.0.0.0-10.0.0.15\" overlaps \"10.0.0.10-10.0.0.20\" in t:1");
        for text in ["10.0.0.0/8 a; ranges;", "default d; ranges;", "delete 10.0.0.0/8; ranges;"] {
            assert_eq!(geo(&["$g"], text).unwrap_err(), "the \"ranges\" directive must be the first directive inside \"geo\" block in t:1", "{text}");
        }
        let g = geo(&["$g"], "proxy 10.0.0.0/8; volatile; proxy_recursive; ranges; ranges; default d; 127.0.0.1-127.0.0.2 a;").unwrap();
        assert_eq!([at(&g, "127.0.0.1"), at(&g, "127.0.0.3")], ["a", "d"]);
    }

    fn warned(text: &str) -> (Geo, Vec<String>) {
        let block = crate::config::parse(&format!("geo {{\n{text}\n}}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap().remove(0).block.unwrap();
        let mut warnings = Vec::new();
        let g = parse_in(&["$g".to_string()], &block, "t:1", false, &mut warnings).unwrap().1;
        (g, warnings)
    }

    #[test]
    fn duplicate_and_missing_networks_warn_as_nginx_does() {
        let (g, warnings) = warned("default a;\ndefault b;\n10.0.0.0/8 x;\n10.0.0.0/16 y;\n10.0.0.0/8 z;\n10.1.2.3/16 w;\ndelete 192.168.0.0/16;\n::1/128 six;\n::1 seven;\ndelete 10.0.0.1/16;\nproxy 10.0.0.1/8;");
        assert_eq!(warnings, [
            "duplicate network \"default\", value: \"b\", old value: \"a\" in t:3",
            "duplicate network \"default\", value: \"b\", old value: \"a\" in t:3",
            "duplicate network \"10.0.0.0/8\", value: \"z\", old value: \"y\" in t:6",
            "low address bits of 10.1.2.3/16 are meaningless in t:7",
            "no network \"192.168.0.0/16\" to delete in t:8",
            "duplicate network \"::1\", value: \"seven\", old value: \"six\" in t:10",
            "low address bits of 10.0.0.1/16 are meaningless in t:11",
            "low address bits of 10.0.0.1/8 are meaningless in t:12",
        ]);
        assert_eq!([at(&g, "10.0.5.5"), at(&g, "10.1.0.1"), at(&g, "192.0.2.1"), at(&g, "::2"), at(&g, "::1")], ["z", "w", "b", "b", "seven"]);
        let (g, warnings) = warned("0.0.0.0/0 x;\ndefault d;");
        assert_eq!(warnings, ["duplicate network \"default\", value: \"d\", old value: \"x\" in t:3"]);
        assert_eq!([at(&g, "192.0.2.1"), at(&g, "::2")], ["d", "d"]);
    }

    #[test]
    fn clients_look_only_at_networks_of_their_own_family() {
        let g = geo(&["$g"], "::ffff:0.0.0.0/96 b; 0.0.0.0/0 a;").unwrap();
        assert_eq!([at(&g, "192.0.2.1"), at(&g, "::ffff:192.0.2.1"), at(&g, "::ffff:0:1"), at(&g, "2001:db8::1")], ["a", "a", "a", ""]);
        let g = geo(&["$g"], "default x; delete 0.0.0.0/0;").unwrap();
        assert_eq!([at(&g, "192.0.2.1"), at(&g, "2001:db8::1")], ["", "x"]);
        let g = geo(&["$g"], "::/0 six;").unwrap();
        assert_eq!([at(&g, "192.0.2.1"), at(&g, "2001:db8::1")], ["", "six"]);
    }

    #[test]
    fn wide_and_split_ranges_are_found_by_search() {
        let g = geo(&["$g"], "ranges; default d; 0.0.0.0-255.255.255.254 any;").unwrap();
        assert_eq!([at(&g, "0.0.0.0"), at(&g, "10.1.2.3"), at(&g, "255.255.255.254"), at(&g, "255.255.255.255"), at(&g, "2001:db8::1")], ["any", "any", "any", "d", "d"]);
        let g = geo(&["$g"], "ranges; default d; 10.0.0.0-10.255.255.255 a; 10.1.0.0-10.1.0.255 b;").unwrap();
        assert_eq!([at(&g, "9.255.255.255"), at(&g, "10.0.0.1"), at(&g, "10.1.0.5"), at(&g, "10.1.1.0"), at(&g, "10.255.255.255"), at(&g, "11.0.0.0")], ["d", "a", "b", "a", "a", "d"]);
    }

    #[test]
    fn duplicate_and_missing_ranges_warn_as_nginx_does() {
        let (g, warnings) = warned("ranges;\ndefault a;\ndefault b;\n10.0.0.0-10.0.255.255 x;\n10.0.0.0-10.0.255.255 y;\n10.1.0.0-10.2.255.255 z;\n10.1.0.0-10.2.255.255 q;\ndelete 10.3.0.0-10.3.0.255;\ndelete 10.0.0.0-10.0.0.255;\n10.0.0.0-10.0.0.255 r;");
        assert_eq!(warnings, [
            "duplicate default geo range value: \"b\", old value: \"a\" in t:4",
            "duplicate range \"10.0.0.0-10.0.255.255\", value: \"y\", old value: \"x\" in t:6",
            "duplicate range \"10.1.0.0-10.2.255.255\", value: \"q\", old value: \"z\" in t:8",
            "duplicate range \"10.1.0.0-10.2.255.255\", value: \"q\", old value: \"z\" in t:8",
            "no address range \"10.3.0.0-10.3.0.255\" to delete in t:9",
            "no address range \"10.0.0.0-10.0.0.255\" to delete in t:10",
        ]);
        assert_eq!([at(&g, "10.0.0.5"), at(&g, "10.0.1.0"), at(&g, "10.2.0.0"), at(&g, "10.3.0.0")], ["r", "y", "q", "b"]);
    }

    #[test]
    fn a_unix_client_or_a_source_that_is_no_address_is_255_255_255_255() {
        let unix = crate::unix::PEER.ip().to_string();
        let g = geo(&["$g"], "default d; 255.255.255.255 none; proxy 0.0.0.0/0;").unwrap();
        let mut r = crate::vars::tests::request();
        r.peer = std::cell::Cell::new(crate::unix::PEER);
        r.headers.push(("X-Forwarded-For".into(), "192.0.2.1".into()));
        assert_eq!(value(&g, &r, &Sent::default()), "none");
        let g = geo(&["$remote_addr", "$g"], "default d; 255.255.255.255 none;").unwrap();
        assert_eq!((value(&g, &r, &Sent::default()), at(&g, "10.0.0.1")), ("none".into(), "d".into()));
        let g = geo(&["$g"], "ranges; 0.0.0.0-255.255.255.254 test; default none;").unwrap();
        assert_eq!([at(&g, &unix), at(&g, "::1"), at(&g, "10.0.0.1")], ["none", "none", "test"]);
        assert_eq!(geo(&["$g"], "ranges; 255.255.255.0-255.255.255.255 top;").unwrap_err(), "invalid range \"255.255.255.0-255.255.255.255\" in t:1");
    }

    #[test]
    fn rules_take_unix_clients_only_as_all_or_unix() {
        let (unix, six, lo) = (crate::unix::PEER.ip(), "::1".parse().unwrap(), "127.0.0.1".parse().unwrap());
        let deny = |n: Option<Net>| [(n, false)];
        assert!(denied(&deny(None), unix) && denied(&deny(None), six) && denied(&deny(None), lo));
        assert!(denied(&deny(Some(super::unix())), unix) && !denied(&deny(Some(super::unix())), six) && !denied(&deny(Some(super::unix())), lo));
        assert!(!denied(&deny(net("::/0")), unix) && denied(&deny(net("::/0")), six));
        assert!(!denied(&deny(net("ff00::/64")), unix) && !denied(&deny(net("ff00::")), unix) && !denied(&deny(net("ff00::/8")), unix));
        let real: std::net::IpAddr = "100::5".parse().unwrap();
        assert!(denied(&deny(net("100::/64")), real) && !denied(&deny(Some(super::unix())), real));
        assert!(denied(&deny(net("127.0.0.1")), lo) && !denied(&deny(net("127.0.0.1")), unix));
    }

    #[test]
    fn rules_of_one_address_family_leave_the_others_alone() {
        let rules = |r: &[(&str, bool)]| r.iter().map(|(n, a)| (if *n == "all" { None } else { Some(net(n).unwrap()) }, *a)).collect::<Vec<_>>();
        let (v4, v6, v4m, unix): (std::net::IpAddr, std::net::IpAddr, std::net::IpAddr, std::net::IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap(), "::ffff:192.0.2.1".parse().unwrap(), crate::unix::PEER.ip());
        let only6 = rules(&[("::/0", true), ("all", false)]);
        assert_eq!([v4, v6, v4m, unix].map(|a| denied(&only6, a)), [true, false, true, true]);
        let deny6 = rules(&[("::/0", false)]);
        assert_eq!([v4, v6, v4m, unix].map(|a| denied(&deny6, a)), [false, true, true, false]);
        let deny4 = rules(&[("0.0.0.0/0", false)]);
        assert_eq!([v4, v6, v4m, unix].map(|a| denied(&deny4, a)), [true, false, true, false]);
        let mixed = rules(&[("10.0.0.0/8", true), ("::/0", false)]);
        assert_eq!([v4, v6, v4m, unix].map(|a| denied(&mixed, a)), [false, true, false, false]);
        let mapped6 = rules(&[("::ffff:192.0.2.1", false)]);
        assert_eq!([v4, v6, v4m].map(|a| denied(&mapped6, a)), [false, false, true]);
        assert_eq!([v4, v6, v4m, unix].map(|a| verdict(&mixed, a)), [None, Some(false), None, None]);
        assert_eq!(verdict(&rules(&[("10.0.0.0/8", true)]), "10.0.0.1".parse().unwrap()), Some(true));
        let unix_first = vec![(Some(super::unix()), true), (None, false)];
        assert_eq!([v4, v6, v4m, unix].map(|a| denied(&unix_first, a)), [true, true, true, false]);
    }

    #[test]
    fn a_unix_client_is_trusted_only_by_unix() {
        let unix = mapped(crate::unix::PEER.ip());
        assert!(super::unix().matches(unix) && !super::unix().matches(ip("::1").unwrap()) && !super::unix().matches(ip("127.0.0.1").unwrap()));
        for n in ["::/0", "ff00::/8", "ff00::", "0.0.0.0/0"] { assert!(!net(n).unwrap().matches(unix), "{n}") }
        assert!(net("::/0").unwrap().matches(ip("::1").unwrap()) && !net("::/0").unwrap().matches(ip("127.0.0.1").unwrap()));
        assert_eq!(forwarded(unix, "10.1.1.1", &[net("::/0").unwrap()], false), unix);
        assert_eq!(forwarded(unix, "10.1.1.1", &[super::unix()], false), ip("10.1.1.1").unwrap());
        let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(forwarded_from(lo, "::ffff:192.0.2.9", &[net("127.0.0.1").unwrap()], false), Some("::ffff:192.0.2.9".parse().unwrap()));
        assert_eq!(forwarded_from("::ffff:10.0.0.1".parse().unwrap(), "10.0.0.1", &[net("10.0.0.0/8").unwrap()], false), Some("10.0.0.1".parse().unwrap()));
        assert_eq!(forwarded_from(lo, "junk", &[net("127.0.0.1").unwrap()], false), None);
        assert_eq!(forwarded_from(lo, "ff00::1", &[net("127.0.0.1").unwrap()], false), None);
        assert_eq!(forwarded_from(lo, "10.0.0.1, ff00::1", &[net("127.0.0.1").unwrap()], true), None);
        assert_eq!(forwarded_from(lo, "ff00::1, 10.0.0.1", &[net("127.0.0.1").unwrap(), net("10.0.0.0/8").unwrap()], true), Some("10.0.0.1".parse().unwrap()));
        assert!(stand_in(crate::unix::PEER.ip()) && stand_in("ff00::1".parse().unwrap()) && !stand_in("100::1".parse().unwrap()) && !stand_in("ff02::1".parse().unwrap()));
        assert_eq!(forwarded_from(lo, "10.0.0.1", &[net("10.0.0.0/8").unwrap()], false), None);
    }

    #[test]
    fn forwarded_addresses() {
        let proxies = [net("127.0.0.1").unwrap()];
        let (lo, a, b) = (ip("127.0.0.1").unwrap(), ip("192.0.2.1").unwrap(), ip("10.0.0.1").unwrap());
        assert_eq!(forwarded(lo, "10.0.0.1, 192.0.2.1", &proxies, false), a);
        assert_eq!(forwarded(lo, "192.0.2.1, 127.0.0.1", &proxies, false), lo);
        assert_eq!(forwarded(lo, "192.0.2.1, 127.0.0.1, ", &proxies, true), a);
        assert_eq!(forwarded(lo, "10.0.0.1,127.0.0.1", &proxies, true), b);
        assert_eq!(forwarded(lo, "junk", &proxies, true), lo);
        assert_eq!(forwarded(a, "10.0.0.1", &proxies, true), a);
        assert_eq!(forwarded(lo, "127.0.0.1:80", &proxies, false), lo);
        assert_eq!([forwarded(lo, "010.0.0.1", &proxies, false), forwarded(lo, "10.0.0.1:080", &proxies, false), forwarded(lo, "10.0.0.1:0", &proxies, false), forwarded(lo, "10.0.0.1:+80", &proxies, false)], [b, b, lo, lo]);
        assert_eq!([forwarded(lo, "[::1]:80", &proxies, false), forwarded(lo, "[::1]", &proxies, false), forwarded(lo, "[::1]x", &proxies, false)], [ip("::1").unwrap(), ip("::1").unwrap(), lo]);
        assert_eq!(forwarded(lo, "255.255.255.255", &proxies, false), lo);
    }

    #[test]
    fn a_forwarded_list_never_splits_at_its_first_character() {
        let proxies = [net("127.0.0.1").unwrap()];
        let (lo, b) = (ip("127.0.0.1").unwrap(), ip("10.0.0.9").unwrap());
        assert_eq!([forwarded(lo, ",10.0.0.9", &proxies, false), forwarded(lo, " 10.0.0.9", &proxies, true), forwarded(lo, ",10.0.0.9,", &proxies, false)], [lo, lo, lo]);
        assert_eq!([forwarded(lo, "x,10.0.0.9", &proxies, false), forwarded(lo, "127.0.0.1,,10.0.0.9", &proxies, true), forwarded(lo, ",127.0.0.1", &proxies, true)], [b, b, lo]);
    }

    #[test]
    fn forwarded_addresses_trust_proxies_of_the_client_family_only() {
        let (lo, six, b) = (ip("127.0.0.1").unwrap(), ip("::1").unwrap(), ip("10.0.0.1").unwrap());
        for p in ["::/0", "::ffff:127.0.0.0/104", "::ffff:0:0/96"] {
            assert_eq!(forwarded(lo, "10.0.0.1", &[net(p).unwrap()], false), lo, "{p}");
        }
        assert_eq!([forwarded(six, "10.0.0.1", &[net("::/0").unwrap()], false), forwarded(lo, "10.0.0.1", &[net("0.0.0.0/0").unwrap()], false), forwarded(six, "10.0.0.1", &[net("0.0.0.0/0").unwrap()], false)], [b, b, six]);
        let g = geo(&["$g"], "proxy ::/0; 10.0.0.0/8 ten; default d;").unwrap();
        let mut r = crate::vars::tests::request();
        r.peer = std::cell::Cell::new(std::net::SocketAddr::new([127, 0, 0, 1].into(), 1));
        r.headers.push(("X-Forwarded-For".into(), "10.1.1.1".into()));
        assert_eq!(value(&g, &r, &Sent::default()), "d");
        let g = geo(&["$g"], "proxy 10.0.0.0/8; 10.0.0.0/8 in; default d;").unwrap();
        r.peer = std::cell::Cell::new(std::net::SocketAddr::new([10, 0, 0, 1].into(), 1));
        r.headers = vec![("X-Forwarded-For".into(), "255.255.255.255".into())].into();
        assert_eq!(value(&g, &r, &Sent::default()), "in");
    }

    #[test]
    fn addresses_and_prefix_lengths_parse_as_nginx_does() {
        assert_eq!([inet_addr("010.0.0.1"), inet_addr("192.168.01.1"), inet_addr("1..2.3"), inet_addr(".1.2.3"), inet_addr("1.2.3.")], [Some(0x0a00_0001), Some(0xc0a8_0101), Some(0x0100_0203), Some(0x0001_0203), Some(0x0102_0300)]);
        assert_eq!([inet_addr("255.255.255.255"), inet_addr("1.2.3.256"), inet_addr("1.2.3"), inet_addr("1.2.3.4.5"), inet_addr(""), inet_addr("1.2.3.4 ")], [None; 6]);
        assert_eq!([net("192.168.01.1/24"), net("10.0.0.1/08"), net("010.0.0.1")], [net("192.168.1.0/24"), net("10.0.0.0/8"), net("10.0.0.1/32")]);
        assert_eq!([net("10.0.0.1/+8"), net("10.0.0.1/"), net("10.0.0.1/33"), net("10.0.0.1/ 8"), net("255.255.255.255"), net("255.255.255.255/32"), net("::/129"), net("::/+0")], [None; 8]);
        assert_eq!(cidr("255.255.255.255"), Some(host_net(std::net::IpAddr::from([255, 255, 255, 255]))));
        for a in ["::", "::1", "1::", "2001:db8::1", "1:2:3:4:5:6:7:8", "::ffff:192.0.2.1", "fe80::1:2", "FE80::A"] { assert_eq!(inet6_addr(a), Some(a.parse().unwrap()), "{a}") }
        assert_eq!([inet6_addr("::ffff:010.0.0.1"), inet6_addr(":1::"), inet6_addr("::ffff:1..2.3")], [Some("::ffff:10.0.0.1".parse().unwrap()), Some("1::".parse().unwrap()), Some("::ffff:1.0.2.3".parse().unwrap())]);
        for a in ["", ":", "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "1:2:3:4:5:6:7", "g::", "1.2.3.4", "::255.255.255.255"] { assert_eq!(inet6_addr(a), None, "{a}") }
        assert_eq!(low_bits("192.168.01.1/24", "t:1").as_deref(), Some("low address bits of 192.168.01.1/24 are meaningless in t:1"));
        let g = geo(&["$g"], "ranges; default d; 010.0.0.1-10.0.0.5 a; 1..2.3-1.0.2.5 b;").unwrap();
        assert_eq!([at(&g, "10.0.0.3"), at(&g, "1.0.2.4"), at(&g, "10.0.0.6")], ["a", "b", "d"]);
        let g = geo(&["$g"], "default d; 192.168.01.0/24 a; 255.255.255.255 b;").unwrap();
        assert_eq!([at(&g, "192.168.1.9"), at(&g, "10.0.0.1")], ["a", "d"]);
        assert_eq!(geo(&["$g"], "10.0.0.0/+8 a;").unwrap_err(), "invalid network \"10.0.0.0/+8\" in t:1");
    }
}
