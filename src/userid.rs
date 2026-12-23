use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

pub use twinx_engine::userid::*;

use crate::vars::{Render, Request, Sent, Template};

#[derive(Debug, Clone, Default)]
pub struct Ctx {
    got: Option<[u32; 4]>,
    set: Option<[u32; 4]>,
    cookie: String,
    reset: bool,
    nested: bool,
    pub logs: Vec<(&'static str, String)>,
}

fn ctx<R>(of: &Userid, r: &Request, f: impl FnOnce(&mut Ctx) -> R) -> R {
    let Ok(mut held) = r.shared.userid_ctx.try_borrow_mut() else { return f(&mut Ctx { nested: true, ..got(of, r) }) };
    let ctx = held.get_or_insert_with(|| got(of, r));
    f(ctx)
}

fn got(of: &Userid, r: &Request) -> Ctx {
    let mut ctx = Ctx::default();
    let Some(cookie) = crate::vars::cookie(&r.headers, &of.name) else { return ctx };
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

fn create(of: &Userid, r: &Request, ctx: &mut Ctx) {
    if ctx.set.is_some() || ctx.nested { return }
    if let Some(got) = ctx.got {
        let reset = Template::requested(r, "$uid_reset").map(|t| t.render(r, &Sent::default())).unwrap_or_default();
        if reset.is_empty() || reset == "0" {
            let b = ctx.cookie.as_bytes();
            if of.mark == 0 || b.len() > 23 && b[22] == of.mark && b[23] == b'=' { return }
            ctx.set = Some(got);
            return
        }
        ctx.reset = true;
        if reset == "log" { ctx.logs.push(("notice", format!("userid cookie \"{}={}\" was reset", of.name, hex(&got)))) }
    }
    static START: OnceLock<u32> = OnceLock::new();
    static V1: AtomicU32 = AtomicU32::new(1);
    static V2: AtomicU32 = AtomicU32::new(0x0303_0302);
    let start = *START.get_or_init(|| {
        let usec = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_micros());
        (usec / 20) << 16 | std::process::id()
    });
    let now = crate::clock::seconds() as u32;
    ctx.set = Some(if of.enable == Enable::V1 {
        [of.service.unwrap_or(0) as u32, now, start, V1.fetch_add(0x100, Ordering::Relaxed)]
    } else {
        let service = match (of.service, r.local.ip()) {
            (Some(s), _) => (s as u32).to_be(),
            (None, _) if crate::unix::is(&r.local) => 0,
            (None, std::net::IpAddr::V4(a)) => u32::from_ne_bytes(a.octets()),
            (None, std::net::IpAddr::V6(a)) => u32::from_ne_bytes(a.octets()[12..].try_into().unwrap()),
        };
        let sequence = V2.try_update(Ordering::Relaxed, Ordering::Relaxed, |s| Some(s.wrapping_add(0x100).max(0x0303_0302))).unwrap_or(0x0303_0302);
        [service, now.to_be(), start.to_be(), sequence.to_be()]
    });
}

pub fn got_value(of: &Userid, r: &Request) -> Option<String> {
    if of.enable == Enable::Off { return None }
    ctx(of, r, |ctx| ctx.got.map(|u| format!("{}={}", of.name, hex(&u))))
}

pub fn set_value(of: &Userid, r: &Request) -> Option<String> {
    if of.enable < Enable::V1 { return None }
    ctx(of, r, |ctx| { create(of, r, ctx); ctx.set.map(|u| format!("{}={}", of.name, hex(&u))) })
}

pub fn headers(of: &Userid, r: &Request) -> (Vec<(String, String)>, Vec<(&'static str, String)>) {
    if of.enable < Enable::V1 { return (Vec::new(), Vec::new()) }
    ctx(of, r, |ctx| {
        create(of, r, ctx);
        let logs = std::mem::take(&mut ctx.logs);
        let Some(set) = ctx.set else { return (Vec::new(), logs) };
        let mut cookie = format!("{}=", of.name);
        if ctx.got.is_none() || ctx.reset {
            let mut encoded = crate::tls::base64(&set.iter().flat_map(|u| u.to_ne_bytes()).collect::<Vec<_>>()).into_bytes();
            if of.mark != 0 { encoded[22] = of.mark }
            cookie += &String::from_utf8_lossy(&encoded);
        } else {
            cookie += &ctx.cookie[..22];
            cookie.push(of.mark as char);
            cookie.push('=');
        }
        match of.expires {
            MAX_EXPIRES => cookie += "; expires=Thu, 31-Dec-37 23:55:55 GMT",
            0 => {}
            e => cookie += &format!("; expires={}", crate::upstream::cookie_time(crate::clock::seconds() + e)),
        }
        cookie += &of.domain;
        cookie += &of.path;
        if of.secure { cookie += "; secure" }
        if of.httponly { cookie += "; httponly" }
        if let Some(s) = of.samesite { cookie += &format!("; samesite={s}") }
        let mut headers = vec![("Set-Cookie".to_string(), cookie)];
        if !of.p3p.is_empty() { headers.push(("P3P".to_string(), of.p3p.clone())) }
        (headers, logs)
    })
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
        let (sent, _) = headers(&u, &r);
        let cookie = &sent[0].1;
        assert!(cookie.starts_with("uid=fwAAA"), "{cookie}");
        assert!(cookie.ends_with("==; expires=Thu, 31-Dec-37 23:55:55 GMT; domain=example.com; path=/; secure; httponly; samesite=none"), "{cookie}");
        let set = set_value(&u, &r).unwrap();
        assert!(set.starts_with("uid=0100007F"), "{set}");
        let mut back = crate::vars::tests::request();
        back.headers.push(("Cookie".into(), cookie[..cookie.find(';').unwrap()].into()));
        assert_eq!(got_value(&u, &back), Some(set));
        assert_eq!(headers(&u, &back).0, Vec::new());
        let marked = conf(&[("userid_mark", "t")]);
        let mut again = crate::vars::tests::request();
        again.headers = back.headers.clone();
        assert!(headers(&marked, &again).0[0].1.starts_with(&format!("uid={}t=; path=/", &cookie[4..26])));
    }

    #[test]
    fn a_reset_that_reads_the_cookie_again_finds_it() {
        let (u, mut r) = (conf(&[]), crate::vars::tests::request());
        r.headers.push(("Cookie".into(), "uid=fwAAAVhvYWRkMDAwAwMDAg==".into()));
        let first = got_value(&u, &r);
        assert!(first.is_some());
        ctx(&u, &r, |_| assert_eq!((got_value(&u, &r), set_value(&u, &r)), (first.clone(), None)));
        assert_eq!(got_value(&u, &r), first);
    }
}
