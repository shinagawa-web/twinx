//! The proxy module: the free functions that read the proxy directives.

use super::*;

/// Finds each prefix location whose `proxy_pass` has a URI part that disagrees with it about the
/// trailing slash. nginx replaces the part of the request URI that matched the location with
/// that URI, so `location /a/ { proxy_pass http://b/c; }` sends `/a/x` as `/cx`, and
/// `location /a { proxy_pass http://b/c/; }` sends `/a/x` as `/c//x`. Exact, regex and named
/// locations, `if` and `limit_except` are left out: there nginx does not replace, or refuses a
/// URI part. So are a `proxy_pass` with variables and a location that rewrites the URI.
pub(super) fn proxy_pass_slashes(block: &[Directive]) -> Vec<(String, String)> {
    fn uri(pass: &str) -> Option<&str> {
        let lower = pass.to_ascii_lowercase();
        let rest = &pass[["http://", "https://"].iter().find(|s| lower.starts_with(*s))?.len()..];
        if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case("unix:") { return rest[5..].find(':').map(|i| &rest[5 + i + 1..]) }
        rest.find('/').map(|i| &rest[i..])
    }
    fn walk(block: &[Directive], out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location")) {
            let inner = d.block.as_deref().unwrap_or_default();
            walk(inner, out);
            if d.name != "location" || inner.iter().any(|e| e.name == "rewrite") { continue }
            let loc = match d.args.as_slice() {
                [m, l] if m == "^~" => l.as_str(),
                [l] if l.starts_with("^~") => &l[2..],
                [l] if !l.starts_with(['=', '~', '@']) => l.as_str(),
                _ => continue,
            };
            let Some(pass) = inner.iter().find(|e| e.name == "proxy_pass" && e.args.len() == 1 && !e.args[0].contains('$')) else { continue };
            let Some(to) = uri(&pass.args[0]).filter(|u| !u.is_empty()) else { continue };
            let (request, sent) = match (loc.ends_with('/'), to.ends_with('/')) {
                (true, false) => (format!("{loc}x"), format!("{to}x")),
                (false, true) => (format!("{loc}/x"), format!("{to}/x")),
                _ => continue,
            };
            out.push((pass.at.clone(), format!("\"proxy_pass {}\" in location \"{loc}\" of {} sends a request for \"{request}\" upstream as \"{sent}\", as the location and the URI part disagree about the trailing slash", pass.args[0], d.at)));
        }
    }
    let mut out = Vec::new();
    walk(block, &mut out);
    out
}

pub(super) fn cookie_flags(args: &[String]) -> Result<Option<CookieFlags>, String> {
    if args == ["off"] { return Ok(None); }
    let cookie = match args[0].strip_prefix('~') {
        Some(re) => CookiePattern::Regex(regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?),
        None => CookiePattern::Text(Template::parse(&args[0])?),
    };
    let flag = |f: &String| Template::parse(f).and_then(|t| if t.0.iter().all(|p| matches!(p, Part::Text(_))) && !COOKIE_FLAGS.iter().any(|k| k.eq_ignore_ascii_case(f)) { Err(format!("invalid parameter \"{f}\"")) } else { Ok(t) });
    Ok(Some(CookieFlags { cookie, flags: args[1..].iter().map(flag).collect::<Result<_, _>>()? }))
}

pub(super) fn cookie_rewrite(args: &[String], domain: bool) -> Result<Option<CookieRewrite>, String> {
    if args.len() == 1 { return if args[0] == "off" { Ok(None) } else { Err(format!("invalid parameter \"{}\"", args[0])) }; }
    let dot = |s: &str| Template::parse(if domain { s.strip_prefix('.').unwrap_or(s) } else { s });
    let Some(re) = args[0].strip_prefix('~') else { return Ok(Some(CookieRewrite { pattern: CookiePattern::Text(dot(&args[0])?), replacement: dot(&args[1])? })) };
    let (caseless, re) = if domain { (true, re) } else { re.strip_prefix('*').map_or((false, re), |re| (true, re)) };
    let regex = regex::Regex::new(&format!("{}{}", if caseless { "(?i)" } else { "" }, pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
    Ok(Some(CookieRewrite { pattern: CookiePattern::Regex(regex), replacement: Template::parse(&args[1])? }))
}
