use crate::pattern::Regex;
use crate::vars::{Names, Template};

#[derive(Debug, Clone)]
pub struct CookieRewrite {
    pub pattern: CookiePattern,
    pub replacement: Template,
}

#[derive(Debug, Clone)]
pub enum CookiePattern {
    Text(Template),
    Regex(Regex),
}

#[derive(Debug, Clone)]
pub struct CookieFlags {
    pub cookie: CookiePattern,
    pub flags: Vec<Template>,
}

pub const COOKIE_FLAGS: [&str; 8] = ["secure", "httponly", "nosecure", "nohttponly", "samesite=none", "samesite=lax", "samesite=strict", "nosamesite"];

pub fn cookie_flags(names: &Names, args: &[String]) -> Result<Option<CookieFlags>, String> {
    if args.len() == 1 { return if args[0] == "off" { Ok(None) } else { Err(format!("invalid parameter \"{}\"", args[0])) }; }
    let cookie = match args[0].strip_prefix('~') {
        Some(re) => CookiePattern::Regex(Regex::new(re, true)?),
        None => CookiePattern::Text(Template::parse_in(names, &args[0])?),
    };
    Ok(Some(CookieFlags { cookie, flags: args[1..].iter().map(|f| Template::parse_in(names, f)).collect::<Result<_, _>>()? }))
}

pub fn cookie_rewrite(names: &Names, args: &[String], domain: bool) -> Result<Option<CookieRewrite>, String> {
    if args.len() == 1 { return if args[0] == "off" { Ok(None) } else { Err(format!("invalid parameter \"{}\"", args[0])) }; }
    let dot = |s: &str| Template::parse_in(names, if domain { s.strip_prefix('.').unwrap_or(s) } else { s });
    let Some(re) = args[0].strip_prefix('~') else { return Ok(Some(CookieRewrite { pattern: CookiePattern::Text(dot(&args[0])?), replacement: dot(&args[1])? })) };
    let (caseless, re) = if domain { (true, re) } else { re.strip_prefix('*').map_or((false, re), |re| (true, re)) };
    let regex = Regex::new(re, caseless)?;
    Ok(Some(CookieRewrite { pattern: CookiePattern::Regex(regex), replacement: Template::parse_in(names, &args[1])? }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(args: &[&str]) -> Result<Option<usize>, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        cookie_flags(&Names::default(), &args).map(|f| f.map(|f| f.flags.len()))
    }

    #[test]
    fn cookie_flags_are_read_when_a_cookie_is_sent() {
        assert_eq!(flags(&["a", "foo"]), Ok(Some(1)));
        assert_eq!(flags(&["a", "secure", "foo", "samesite=x"]), Ok(Some(3)));
        assert_eq!(flags(&["off"]), Ok(None));
        for one in ["a", "~a", "~("] { assert_eq!(flags(&[one]), Err(format!("invalid parameter \"{one}\""))) }
    }
}
