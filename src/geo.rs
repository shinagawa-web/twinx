pub use crate::plain::geo::*;
use crate::vars::{Render, Request, Sent};

pub fn cached(geo: &Geo, r: &Request, s: &Sent) -> String {
    let key = std::ptr::from_ref(geo) as usize;
    if let Some(v) = r.shared.geo.lock().unwrap().iter().find(|v| v.0 == key && !geo.volatile) { return v.1.clone() }
    let value = value(geo, r, s);
    if !geo.volatile { r.shared.geo.lock().unwrap().push((key, value.clone())) }
    value
}

pub fn value(geo: &Geo, r: &Request, s: &Sent) -> String {
    let found = match &geo.source {
        Some(t) => ip(&t.render(r, s)),
        None => Some(mapped(r.peer.ip())).filter(|a| !unix().holds(*a)),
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
        r.peer = std::net::SocketAddr::new(addr.parse().unwrap(), 1);
        value(g, &r, &Sent::default())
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
        let g = geo(&["$g"], "ranges; default d; 127.0.0.0-127.0.0.255 a; 127.0.0.1-127.0.0.2 b; delete 127.0.0.2-127.0.0.2;").unwrap();
        assert_eq!([at(&g, "127.0.0.0"), at(&g, "127.0.0.1"), at(&g, "127.0.0.2"), at(&g, "127.0.1.0")], ["a", "b", "d", "d"]);
        assert_eq!(geo(&["$g"], "ranges; 2.0.0.0-1.0.0.0 x;").unwrap_err(), "invalid range \"2.0.0.0-1.0.0.0\" in t:1");
    }

    #[test]
    fn a_unix_client_or_a_source_that_is_no_address_is_255_255_255_255() {
        let unix = crate::unix::PEER.ip().to_string();
        let g = geo(&["$g"], "default d; 255.255.255.255 none; proxy 0.0.0.0/0;").unwrap();
        let mut r = crate::vars::tests::request();
        r.peer = crate::unix::PEER;
        r.headers.push(("X-Forwarded-For".into(), "192.0.2.1".into()));
        assert_eq!(value(&g, &r, &Sent::default()), "none");
        let g = geo(&["$remote_addr", "$g"], "default d; 255.255.255.255 none;").unwrap();
        assert_eq!((value(&g, &r, &Sent::default()), at(&g, "10.0.0.1")), ("none".into(), "d".into()));
        let g = geo(&["$g"], "ranges; 0.0.0.0-255.255.255.254 test; default none;").unwrap();
        assert_eq!([at(&g, &unix), at(&g, "::1"), at(&g, "10.0.0.1")], ["none", "none", "test"]);
        let g = geo(&["$g"], "ranges; 255.255.255.0-255.255.255.255 top; default d;").unwrap();
        assert_eq!([at(&g, &unix), at(&g, "::1")], ["top", "top"]);
    }

    #[test]
    fn rules_take_unix_clients_only_as_all_or_unix() {
        let (unix, six, lo) = (mapped(crate::unix::PEER.ip()), ip("::1").unwrap(), ip("127.0.0.1").unwrap());
        assert!(takes(None, unix) && takes(None, six) && takes(None, lo));
        assert!(takes(Some(&super::unix()), unix) && !takes(Some(&super::unix()), six) && !takes(Some(&super::unix()), lo));
        let any6 = net("::/0").unwrap();
        assert!(!takes(Some(&any6), unix) && takes(Some(&any6), six));
        assert!(takes(Some(&net("127.0.0.1").unwrap()), lo) && !takes(Some(&net("127.0.0.1").unwrap()), unix));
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
    }
}
