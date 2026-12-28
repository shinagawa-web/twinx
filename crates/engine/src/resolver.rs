use core::net::SocketAddr;
use std::time::Duration;

pub const A: u16 = 1;
pub const AAAA: u16 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub servers: Vec<SocketAddr>,
    pub valid: Option<Duration>,
    pub types: Vec<u16>,
}

impl Params {
    pub fn parse(args: &[String], at: &str, host: &dyn crate::host::Host, noted: bool, notes: &mut crate::config::Notes) -> Result<Params, String> {
        let (mut servers, mut valid, mut types, mut named) = (Vec::new(), None, vec![A, AAAA], false);
        for a in args {
            if let Some((qtype, on)) = a.strip_prefix("ipv4=").filter(|_| crate::nginx_version::since("1.23")).map(|v| (A, v)).or_else(|| a.strip_prefix("ipv6=").map(|v| (AAAA, v))) {
                types.retain(|t| *t != qtype);
                match on { "on" => types.push(qtype), "off" => {}, _ => return Err(format!("invalid parameter: {a}")) }
                types.sort();
                continue;
            }
            if let Some(v) = a.strip_prefix("valid=") {
                let secs = crate::expires::parse_time(v).filter(|s| *s >= 0).ok_or_else(|| format!("invalid parameter: {a}"))?;
                valid = Some(Duration::from_secs(secs as u64));
                continue;
            }
            named = true;
            if let Some(e) = crate::addr::unix_error(a, false) { return Err(format!("{e} in resolver \"{a}\"")) }
            if crate::addr::unix_path(a).is_some() {
                let what = format!("resolver \"{a}\" is accepted by nginx; twinx's server does not run it");
                if !notes.analyzing() { return Err(what) }
                notes.note(at, what);
                continue;
            }
            if let Some(e) = crate::addr::url_error(a, false, false) { return Err(format!("{e} in resolver \"{a}\"")) }
            if let Ok(addr) = a.parse().or_else(|_| format!("{a}:53").parse()) {
                servers.push(addr);
                continue;
            }
            let not_found = || format!("host not found in resolver \"{a}\"");
            let written = crate::addr::host_port(a, 53).filter(|(name, _)| name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)));
            let (name, port) = written.ok_or_else(not_found)?;
            if crate::addr::not_found(host, name) { return Err(not_found()) }
            if noted {
                notes.note(at, format!("host \"{a}\" not resolved"));
                continue;
            }
            let found = crate::addr::addresses(host, name, port);
            if found.is_empty() { return Err(not_found()) }
            servers.extend(found);
        }
        if types.is_empty() { return Err("\"ipv4\" and \"ipv6\" cannot both be \"off\"".into()); }
        if !named { return Err("no name servers defined".into()) }
        Ok(Params { servers, valid, types })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::tests::Literals;
    use crate::nginx_version::NginxVersion;
    use crate::report::tests::{checked_unresolved, unresolved};

    fn checked(args: &[String]) -> Result<Params, String> {
        Params::parse(args, "", &Literals, true, &mut crate::config::Notes::default())
    }

    #[test]
    fn parses_the_directive() {
        let r = checked(&["127.0.0.1:5353".into(), "127.0.0.2".into(), "valid=5s".into()]).unwrap();
        assert_eq!((r.servers[1].port(), r.valid), (53, Some(Duration::from_secs(5))));
        assert_eq!(checked(&["valid=x".into()]).unwrap_err(), "invalid parameter: valid=x");
        assert_eq!(checked(&["a b".into()]).unwrap_err(), "host not found in resolver \"a b\"");
        for bad in ["127.0.0.1:x", "127.0.0.1:70000", "[::1]:x", "::1"] { assert_eq!(checked(&[bad.into()]).unwrap_err(), format!("invalid port in resolver \"{bad}\"")); }
        assert_eq!(r.types, vec![A, AAAA]);
        let parse = |a: &[&str]| checked(&["127.0.0.1"].iter().chain(a).map(|s| s.to_string()).collect::<Vec<_>>()).map(|r| r.types);
        assert_eq!(parse(&["ipv4=off"]), Ok(vec![AAAA]));
        assert_eq!(parse(&["ipv6=off"]), Ok(vec![A]));
        assert_eq!(parse(&["ipv6=on", "ipv4=on"]), Ok(vec![A, AAAA]));
        assert_eq!(parse(&["ipv4=off", "ipv4=on"]), Ok(vec![A, AAAA]));
        assert_eq!(parse(&["ipv6=x"]), Err("invalid parameter: ipv6=x".into()));
        assert_eq!(parse(&["ipv4=off", "ipv6=off"]), Err("\"ipv4\" and \"ipv6\" cannot both be \"off\"".into()));
    }

    #[test]
    fn parameters_alone_define_no_name_server() {
        for args in [&["valid=10s"][..], &["ipv6=off"], &["ipv6=on", "valid=1s"]] {
            assert_eq!(checked(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap_err(), "no name servers defined", "{args:?}");
        }
        let mut notes = crate::config::Notes::taking();
        assert!(Params::parse(&["late.invalid".to_string()], "t.conf:3", &Literals, true, &mut notes).unwrap().servers.is_empty());
    }

    #[test]
    fn unix_paths_are_refused_as_nginx_refuses_them() {
        let long = format!("unix:/{}", "a".repeat(107));
        assert_eq!(checked(&["unix:".into()]).unwrap_err(), "no path in the unix domain socket in resolver \"unix:\"");
        assert_eq!(checked(&[long.clone()]).unwrap_err(), format!("too long path in the unix domain socket in resolver \"{long}\""));
    }

    #[test]
    fn a_unix_resolver_is_accepted_at_check_and_refused_at_run() {
        let args = ["unix:/run/dns.sock".to_string(), "127.0.0.1".to_string()];
        let mut notes = crate::config::Notes::taking();
        assert_eq!(Params::parse(&args, "t.conf:3", &Literals, true, &mut notes).unwrap().servers, vec!["127.0.0.1:53".parse().unwrap()]);
        let noted: Vec<String> = notes.into_vec().into_iter().map(|n| n.to_string()).collect();
        assert_eq!(noted, ["t.conf:3: resolver \"unix:/run/dns.sock\" is accepted by nginx; twinx's server does not run it"]);
        assert_eq!(Params::parse(&args, "t.conf:3", &Literals, true, &mut crate::config::Notes::default()).unwrap_err(), "resolver \"unix:/run/dns.sock\" is accepted by nginx; twinx's server does not run it");
    }

    #[test]
    fn a_name_that_does_not_resolve_is_refused_as_written() {
        let names = ["nosuch.invalid".to_string()];
        let parse = |a: &str| Params::parse(&["127.0.0.1".to_string(), a.to_string()], "t.conf:3", &unresolved(&names), true, &mut crate::config::Notes::taking()).map(|r| r.servers.len());
        for a in ["nosuch.invalid", "nosuch.invalid:5353", "NoSuch.invalid"] { assert_eq!(parse(a), Err(format!("host not found in resolver \"{a}\""))); }
        assert_eq!(parse("other.invalid"), Ok(1));
        for (text, line) in [
            ("events { }\nhttp {\nresolver nosuch.invalid:53;\n}\n", 3),
            ("events { }\nhttp {\nserver {\nlocation / {\nresolver nosuch.invalid:53;\n}\n}\n}\n", 5),
            ("events { }\nhttp {\nupstream u {\nserver 127.0.0.1:1;\nresolver nosuch.invalid:53;\n}\n}\n", 5),
            ("events { }\nstream {\nserver {\nlisten 8080;\nreturn x;\nresolver nosuch.invalid:53;\n}\n}\n", 6),
            ("events { }\nstream {\nupstream u {\nserver 127.0.0.1:1;\nresolver nosuch.invalid:53;\n}\n}\n", 5),
            ("events { }\nmail {\nauth_http 127.0.0.1:1;\nresolver nosuch.invalid:53;\n}\n", 4),
        ] {
            let said = |minor: &str, names: &[String]| crate::nginx_version::with(Some(NginxVersion::find(minor).unwrap()), || {
                let r = checked_unresolved(text, Vec::new(), names);
                (r.error.map(|e| (e.message, e.at.map(|a| a.1))), r.notes.iter().any(|n| n.what == "host \"nosuch.invalid:53\" not resolved"))
            });
            for minor in (18..=31).map(|n| format!("1.{n}")) {
                if text.contains("upstream") && minor.as_str() < "1.27" {
                    assert_eq!(said(&minor, &names), (Some(("\"resolver\" directive is not allowed here".into(), Some(line))), false), "{minor} {text}");
                    continue;
                }
                assert_eq!(said(&minor, &names), (Some(("host not found in resolver \"nosuch.invalid:53\"".into(), Some(line))), false), "{minor} {text}");
                assert_eq!(said(&minor, &[]), (None, true), "{minor} {text}");
            }
        }
    }

    #[test]
    fn loading_looks_the_name_up() {
        struct Dns(Literals);
        impl crate::host::Host for Dns {
            fn root(&self) -> bool { self.0.root() }
            fn cpus(&self) -> usize { self.0.cpus() }
            fn page_size(&self) -> u64 { self.0.page_size() }
            fn cacheline(&self) -> u64 { self.0.cacheline() }
            fn hostname(&self) -> Option<String> { self.0.hostname() }
            fn user(&self, name: &str) -> std::io::Result<u32> { self.0.user(name) }
            fn group(&self, name: &str) -> std::io::Result<u32> { self.0.group(name) }
            fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { self.0.resolve(host, port) }
            fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { if name == "dns.example" { vec!["::1".parse().unwrap(), "127.0.0.9".parse().unwrap()] } else { Vec::new() } }
            fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { self.0.trial_map(size) }
            fn files(&self) -> &dyn crate::config::Files { self.0.files() }
        }
        let parse = |a: &str| {
            let [checked, run] = [crate::config::Notes::taking(), crate::config::Notes::default()].map(|mut notes| {
                let read = Params::parse(&[a.to_string()], "t.conf:3", &Dns(Literals), false, &mut notes).map(|r| r.servers);
                (read, notes.into_vec().len())
            });
            assert_eq!(checked, run);
            run
        };
        assert_eq!(parse("dns.example:5353"), (Ok(vec!["127.0.0.9:5353".parse().unwrap(), "[::1]:5353".parse().unwrap()]), 0));
        assert_eq!(parse("nosuch.invalid:5353"), (Err("host not found in resolver \"nosuch.invalid:5353\"".into()), 0));
        let files = crate::config::tests::Mem(Vec::new());
        for block in ["http {\nresolver nosuch.invalid;\n}\n", "stream {\nresolver nosuch.invalid;\n}\n", "mail {\nresolver nosuch.invalid;\n}\n"] {
            let r = crate::report::check_loading(format!("events {{ }}\n{block}").as_bytes(), std::path::Path::new("t.conf"), &files, &Literals, &mut |_: crate::conf::ssl::Load, _: &str| Ok(()));
            assert_eq!(r.error.map(|e| (e.message, e.at.map(|a| a.1))), Some(("host not found in resolver \"nosuch.invalid\"".into(), Some(3))), "{block}");
        }
        for (block, line) in [
            ("resolver off;\nserver {\nlisten 8080;\nreturn x;\n}", 3),
            ("server {\nlisten 8080;\nreturn x;\nresolver off;\n}", 6),
            ("upstream u {\nserver 127.0.0.1:1;\nresolver off;\n}", 5),
            ("resolver off;\nupstream u {\nzone u 1m;\nserver example.com:1 resolve;\n}", 3),
        ] {
            let r = crate::report::check_loading(format!("events {{ }}\nstream {{\n{block}\n}}\n").as_bytes(), std::path::Path::new("t.conf"), &files, &Literals, &mut |_: crate::conf::ssl::Load, _: &str| Ok(()));
            assert_eq!(r.error.map(|e| (e.message, e.at.map(|a| a.1))), Some(("host not found in resolver \"off\"".into(), Some(line))), "{block}");
        }
    }
}
