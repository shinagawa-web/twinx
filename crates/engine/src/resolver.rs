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
    pub fn parse(args: &[String], at: &str, notes: &mut crate::config::Notes) -> Result<Params, String> {
        let (mut servers, mut valid, mut types) = (Vec::new(), None, vec![A, AAAA]);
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
            if let Some(e) = crate::addr::unix_error(a, false) { return Err(format!("{e} in resolver \"{a}\"")) }
            if let Some(e) = crate::addr::url_error(a, false, false) { return Err(format!("{e} in resolver \"{a}\"")) }
            let addr = match a.parse().or_else(|_| format!("{a}:53").parse()) {
                Ok(addr) => addr,
                Err(_) if notes.analyzing() && crate::addr::host_port(a, 53).is_some_and(|(name, _)| name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))) => {
                    notes.note(at, format!("host \"{a}\" not resolved"));
                    continue;
                }
                Err(_) => return Err(format!("host not found in resolver \"{a}\"")),
            };
            servers.push(addr);
        }
        if types.is_empty() { return Err("\"ipv4\" and \"ipv6\" cannot both be \"off\"".into()); }
        Ok(Params { servers, valid, types })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(args: &[String]) -> Result<Params, String> {
        Params::parse(args, "", &mut crate::config::Notes::default())
    }

    #[test]
    fn parses_the_directive() {
        let r = checked(&["127.0.0.1:5353".into(), "127.0.0.2".into(), "valid=5s".into()]).unwrap();
        assert_eq!((r.servers[1].port(), r.valid), (53, Some(Duration::from_secs(5))));
        assert_eq!(checked(&["valid=x".into()]).unwrap_err(), "invalid parameter: valid=x");
        assert_eq!(checked(&["a b".into()]).unwrap_err(), "host not found in resolver \"a b\"");
        for bad in ["127.0.0.1:x", "127.0.0.1:70000", "[::1]:x", "::1"] { assert_eq!(checked(&[bad.into()]).unwrap_err(), format!("invalid port in resolver \"{bad}\"")); }
        assert_eq!(r.types, vec![A, AAAA]);
        let parse = |a: &[&str]| checked(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>()).map(|r| r.types);
        assert_eq!(parse(&["ipv4=off"]), Ok(vec![AAAA]));
        assert_eq!(parse(&["ipv6=off"]), Ok(vec![A]));
        assert_eq!(parse(&["ipv6=on", "ipv4=on"]), Ok(vec![A, AAAA]));
        assert_eq!(parse(&["ipv4=off", "ipv4=on"]), Ok(vec![A, AAAA]));
        assert_eq!(parse(&["ipv6=x"]), Err("invalid parameter: ipv6=x".into()));
        assert_eq!(parse(&["ipv4=off", "ipv6=off"]), Err("\"ipv4\" and \"ipv6\" cannot both be \"off\"".into()));
    }

    #[test]
    fn unix_paths_are_refused_as_nginx_refuses_them() {
        let long = format!("unix:/{}", "a".repeat(107));
        assert_eq!(checked(&["unix:".into()]).unwrap_err(), "no path in the unix domain socket in resolver \"unix:\"");
        assert_eq!(checked(&[long.clone()]).unwrap_err(), format!("too long path in the unix domain socket in resolver \"{long}\""));
    }
}
