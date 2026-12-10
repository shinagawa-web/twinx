use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

use crate::vars::{Render, Request, Sent, Template};

const MAX_EXPIRES: i64 = 2145916555;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Enable { #[default] Off, Log, V1, On }

#[derive(Debug, Clone, PartialEq)]
pub struct Userid {
    pub enable: Enable,
    pub service: Option<u32>,
    pub name: String,
    pub domain: String,
    pub path: String,
    pub p3p: String,
    pub expires: i64,
    pub mark: u8,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: Option<&'static str>,
}

impl Default for Userid {
    fn default() -> Userid {
        Userid { enable: Enable::Off, service: None, name: "uid".into(), domain: String::new(), path: "; path=/".into(), p3p: String::new(), expires: 0, mark: 0, secure: false, httponly: false, samesite: None }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Ctx {
    got: Option<[u32; 4]>,
    set: Option<[u32; 4]>,
    cookie: String,
    reset: bool,
    pub logs: Vec<(&'static str, String)>,
}

impl Userid {
    pub fn directive(&mut self, name: &str, args: &[String]) -> Result<(), String> {
        let value = args[0].as_str();
        match name {
            "userid" => self.enable = match value {
                "off" => Enable::Off, "log" => Enable::Log, "v1" => Enable::V1, "on" => Enable::On,
                _ => return Err(format!("invalid value \"{value}\"")),
            },
            "userid_service" => self.service = Some(value.parse().map_err(|_| "\"userid_service\" directive invalid number".to_string())?),
            "userid_name" => self.name = value.to_string(),
            "userid_domain" => self.domain = if value == "none" { String::new() } else { format!("; domain={value}") },
            "userid_path" => self.path = format!("; path={value}"),
            "userid_p3p" => self.p3p = if value == "none" { String::new() } else { value.to_string() },
            "userid_expires" => self.expires = match value {
                "max" => MAX_EXPIRES,
                "off" => 0,
                _ => crate::expires::parse_time(value).filter(|t| *t >= 0).ok_or("\"userid_expires\" directive invalid value")?,
            },
            "userid_mark" => self.mark = match value.as_bytes() {
                b"off" => 0,
                [c] if c.is_ascii_alphanumeric() || *c == b'=' => *c,
                _ => return Err("\"userid_mark\" directive value must be \"off\" or a single letter, digit or \"=\"".into()),
            },
            _ => {
                (self.secure, self.httponly, self.samesite) = (false, false, None);
                for a in args {
                    match a.as_str() {
                        "off" => {}
                        "secure" => self.secure = true,
                        "httponly" => self.httponly = true,
                        "samesite=strict" => self.samesite = Some("strict"),
                        "samesite=lax" => self.samesite = Some("lax"),
                        "samesite=none" => self.samesite = Some("none"),
                        _ => return Err(format!("invalid value \"{a}\"")),
                    }
                }
            }
        }
        Ok(())
    }

    fn ctx<R>(&self, r: &Request, f: impl FnOnce(&mut Ctx) -> R) -> R {
        let mut held = r.shared.userid_ctx.lock().unwrap();
        let ctx = held.get_or_insert_with(|| self.got(r));
        f(ctx)
    }

    fn got(&self, r: &Request) -> Ctx {
        let mut ctx = Ctx::default();
        let Some(cookie) = crate::vars::cookie(&r.headers, &self.name) else { return ctx };
        ctx.cookie = cookie;
        if ctx.cookie.len() < 22 {
            ctx.logs.push(("error", format!("client sent too short userid cookie \"{}\"", ctx.cookie)));
            return ctx
        }
        match ctx.cookie.get(..22).and_then(crate::vars::decode_base64).filter(|d| d.len() == 16) {
            Some(d) => ctx.got = Some(std::array::from_fn(|i| u32::from_ne_bytes(d[i * 4..i * 4 + 4].try_into().unwrap()))).filter(|u| u[3] != 0),
            None => ctx.logs.push(("error", format!("client sent invalid userid cookie \"{}\"", ctx.cookie))),
        }
        ctx
    }

    fn create(&self, r: &Request, ctx: &mut Ctx) {
        if ctx.set.is_some() { return }
        if let Some(got) = ctx.got {
            let reset = Template::requested(r, "$uid_reset").map(|t| t.render(r, &Sent::default())).unwrap_or_default();
            if reset.is_empty() || reset == "0" {
                let b = ctx.cookie.as_bytes();
                if self.mark == 0 || b.len() > 23 && b[22] == self.mark && b[23] == b'=' { return }
                ctx.set = Some(got);
                return
            }
            ctx.reset = true;
            if reset == "log" { ctx.logs.push(("notice", format!("userid cookie \"{}={}\" was reset", self.name, hex(&got)))) }
        }
        static START: OnceLock<u32> = OnceLock::new();
        static V1: AtomicU32 = AtomicU32::new(1);
        static V2: AtomicU32 = AtomicU32::new(0x0303_0302);
        let start = *START.get_or_init(|| {
            let usec = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_micros());
            (usec / 20) << 16 | std::process::id()
        });
        let now = crate::clock::seconds() as u32;
        ctx.set = Some(if self.enable == Enable::V1 {
            [self.service.unwrap_or(0), now, start, V1.fetch_add(0x100, Ordering::Relaxed)]
        } else {
            let service = match (self.service, r.local.ip()) {
                (Some(s), _) => s.to_be(),
                (None, _) if crate::unix::is(&r.local) => 0,
                (None, std::net::IpAddr::V4(a)) => u32::from_ne_bytes(a.octets()),
                (None, std::net::IpAddr::V6(a)) => u32::from_ne_bytes(a.octets()[12..].try_into().unwrap()),
            };
            let sequence = V2.try_update(Ordering::Relaxed, Ordering::Relaxed, |s| Some(s.wrapping_add(0x100).max(0x0303_0302))).unwrap_or(0x0303_0302);
            [service, now.to_be(), start.to_be(), sequence.to_be()]
        });
    }

    pub fn got_value(&self, r: &Request) -> Option<String> {
        if self.enable == Enable::Off { return None }
        self.ctx(r, |ctx| ctx.got.map(|u| format!("{}={}", self.name, hex(&u))))
    }

    pub fn set_value(&self, r: &Request) -> Option<String> {
        if self.enable < Enable::V1 { return None }
        self.ctx(r, |ctx| { self.create(r, ctx); ctx.set.map(|u| format!("{}={}", self.name, hex(&u))) })
    }

    pub fn headers(&self, r: &Request) -> (Vec<(String, String)>, Vec<(&'static str, String)>) {
        if self.enable < Enable::V1 { return (Vec::new(), Vec::new()) }
        self.ctx(r, |ctx| {
            self.create(r, ctx);
            let logs = std::mem::take(&mut ctx.logs);
            let Some(set) = ctx.set else { return (Vec::new(), logs) };
            let mut cookie = format!("{}=", self.name);
            if ctx.got.is_none() || ctx.reset {
                let mut encoded = crate::tls::base64(&set.iter().flat_map(|u| u.to_ne_bytes()).collect::<Vec<_>>()).into_bytes();
                if self.mark != 0 { encoded[22] = self.mark }
                cookie += &String::from_utf8_lossy(&encoded);
            } else {
                cookie += &ctx.cookie[..22];
                cookie.push(self.mark as char);
                cookie.push('=');
            }
            match self.expires {
                MAX_EXPIRES => cookie += "; expires=Thu, 31-Dec-37 23:55:55 GMT",
                0 => {}
                e => cookie += &format!("; expires={}", crate::upstream::cookie_time(crate::clock::seconds() + e)),
            }
            cookie += &self.domain;
            cookie += &self.path;
            if self.secure { cookie += "; secure" }
            if self.httponly { cookie += "; httponly" }
            if let Some(s) = self.samesite { cookie += &format!("; samesite={s}") }
            let mut headers = vec![("Set-Cookie".to_string(), cookie)];
            if !self.p3p.is_empty() { headers.push(("P3P".to_string(), self.p3p.clone())) }
            (headers, logs)
        })
    }
}

fn hex(u: &[u32; 4]) -> String {
    u.iter().map(|v| format!("{v:08X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(directives: &[(&str, &str)]) -> Userid {
        let mut u = Userid { enable: Enable::On, ..Userid::default() };
        for (name, value) in directives { u.directive(name, &value.split(' ').map(String::from).collect::<Vec<_>>()).unwrap() }
        u
    }

    #[test]
    fn a_new_visitor_gets_a_cookie_and_a_returning_one_keeps_it() {
        let u = conf(&[("userid_flags", "httponly samesite=none secure"), ("userid_domain", "example.com"), ("userid_expires", "max")]);
        let mut r = crate::vars::tests::request();
        r.local = "127.0.0.1:80".parse().unwrap();
        let (headers, _) = u.headers(&r);
        let cookie = &headers[0].1;
        assert!(cookie.starts_with("uid=fwAAA"), "{cookie}");
        assert!(cookie.ends_with("==; expires=Thu, 31-Dec-37 23:55:55 GMT; domain=example.com; path=/; secure; httponly; samesite=none"), "{cookie}");
        let set = u.set_value(&r).unwrap();
        assert!(set.starts_with("uid=0100007F"), "{set}");
        let mut back = crate::vars::tests::request();
        back.headers.push(("Cookie".into(), cookie[..cookie.find(';').unwrap()].into()));
        assert_eq!(u.got_value(&back), Some(set));
        assert_eq!(u.headers(&back).0, Vec::new());
        let marked = conf(&[("userid_mark", "t")]);
        let mut again = crate::vars::tests::request();
        again.headers = back.headers.clone();
        assert!(marked.headers(&again).0[0].1.starts_with(&format!("uid={}t=; path=/", &cookie[4..26])));
    }

    #[test]
    fn directives_are_checked_as_nginx_does() {
        let mut u = Userid::default();
        let err = |u: &mut Userid, n: &str, v: &str| u.directive(n, &[v.to_string()]).unwrap_err();
        assert_eq!(err(&mut u, "userid", "yes"), "invalid value \"yes\"");
        assert_eq!(err(&mut u, "userid_mark", "ab"), "\"userid_mark\" directive value must be \"off\" or a single letter, digit or \"=\"");
        assert_eq!(err(&mut u, "userid_flags", "bad"), "invalid value \"bad\"");
        assert_eq!(err(&mut u, "userid_expires", "x"), "\"userid_expires\" directive invalid value");
        let u = conf(&[("userid_domain", "none"), ("userid_p3p", "none"), ("userid_service", "65534"), ("userid", "v1")]);
        assert_eq!((u.domain.as_str(), u.p3p.as_str(), u.service, u.enable), ("", "", Some(65534), Enable::V1));
    }
}
