use crate::config::Directive;

const NEXT_UPSTREAM: &[(&str, u32)] = &[
    ("error", 1 << 1), ("timeout", 1 << 2), ("invalid_header", 1 << 3), ("non_idempotent", 1 << 14), ("http_500", 1 << 4), ("http_502", 1 << 5),
    ("http_503", 1 << 6), ("http_504", 1 << 7), ("http_403", 1 << 8), ("http_404", 1 << 9), ("http_429", 1 << 10), ("updating", 1 << 11), ("off", 1 << 31),
];

const GRPC_NEXT_UPSTREAM: &[(&str, u32)] = &[
    ("error", 1 << 1), ("timeout", 1 << 2), ("invalid_header", 1 << 3), ("non_idempotent", 1 << 14), ("http_500", 1 << 4), ("http_502", 1 << 5),
    ("http_503", 1 << 6), ("http_504", 1 << 7), ("http_403", 1 << 8), ("http_404", 1 << 9), ("http_429", 1 << 10), ("off", 1 << 31),
];

const GATEWAY_NEXT_UPSTREAM: &[(&str, u32)] = &[
    ("error", 1 << 1), ("timeout", 1 << 2), ("invalid_header", 1 << 3), ("non_idempotent", 1 << 14), ("http_500", 1 << 4), ("http_503", 1 << 6),
    ("http_403", 1 << 8), ("http_404", 1 << 9), ("http_429", 1 << 10), ("updating", 1 << 11), ("off", 1 << 31),
];

const MEMCACHED_NEXT_UPSTREAM: &[(&str, u32)] = &[("error", 1 << 1), ("timeout", 1 << 2), ("invalid_response", 1 << 3), ("not_found", 1 << 9), ("off", 1 << 31)];

const TUNNEL_NEXT_UPSTREAM: &[(&str, u32)] = &[("error", 1 << 1), ("timeout", 1 << 2), ("off", 1 << 31)];

const CACHE_METHODS: &[(&str, u32)] = &[("GET", 1 << 1), ("HEAD", 1 << 2), ("POST", 1 << 3)];

const IGNORE_HEADERS: &[(&str, u32)] = &[
    ("X-Accel-Redirect", 1 << 1), ("X-Accel-Expires", 1 << 2), ("X-Accel-Limit-Rate", 1 << 6), ("X-Accel-Buffering", 1 << 7),
    ("X-Accel-Charset", 1 << 8), ("Expires", 1 << 3), ("Cache-Control", 1 << 4), ("Set-Cookie", 1 << 5), ("Vary", 1 << 9),
];

const GZIP_PROXIED: &[(&str, u32)] = &[
    ("off", 1 << 1), ("expired", 1 << 2), ("no-cache", 1 << 3), ("no-store", 1 << 4), ("private", 1 << 5), ("no_last_modified", 1 << 6),
    ("no_etag", 1 << 7), ("auth", 1 << 8), ("any", 1 << 9),
];

const KEEPALIVE_DISABLE: &[(&str, u32)] = &[("none", 1 << 1), ("msie6", 1 << 2), ("safari", 1 << 3)];

const DAV_METHODS: &[(&str, u32)] = &[("off", 1 << 1), ("put", 1 << 4), ("delete", 1 << 5), ("mkcol", 1 << 6), ("copy", 1 << 7), ("move", 1 << 8)];

const USERID_FLAGS: &[(&str, u32)] = &[
    ("off", 1 << 1), ("secure", 1 << 2), ("httponly", 1 << 3), ("samesite=strict", (1 << 4) | (1 << 5)), ("samesite=lax", (1 << 4) | (1 << 6)), ("samesite=none", (1 << 4) | (1 << 7)),
];

const IMAP_AUTH: &[(&str, u32)] = &[("plain", 1 << 1), ("login", 1 << 2), ("cram-md5", 1 << 4), ("external", 1 << 5)];

const POP3_AUTH: &[(&str, u32)] = &[("plain", 1 << 1), ("apop", 1 << 3), ("cram-md5", 1 << 4), ("external", 1 << 5)];

const SMTP_AUTH: &[(&str, u32)] = &[("plain", 1 << 1), ("login", 1 << 2), ("cram-md5", 1 << 4), ("external", 1 << 5), ("none", 1 << 6)];

fn masks(name: &str) -> Option<&'static [(&'static str, u32)]> {
    Some(match name {
        "proxy_next_upstream" | "proxy_cache_use_stale" => NEXT_UPSTREAM,
        "grpc_next_upstream" => GRPC_NEXT_UPSTREAM,
        "fastcgi_next_upstream" | "fastcgi_cache_use_stale" | "scgi_next_upstream" | "scgi_cache_use_stale" | "uwsgi_next_upstream" | "uwsgi_cache_use_stale" => GATEWAY_NEXT_UPSTREAM,
        "memcached_next_upstream" => MEMCACHED_NEXT_UPSTREAM,
        "tunnel_next_upstream" => TUNNEL_NEXT_UPSTREAM,
        "proxy_cache_methods" | "fastcgi_cache_methods" | "scgi_cache_methods" | "uwsgi_cache_methods" => CACHE_METHODS,
        "proxy_ignore_headers" | "fastcgi_ignore_headers" | "scgi_ignore_headers" | "uwsgi_ignore_headers" | "grpc_ignore_headers" => IGNORE_HEADERS,
        "gzip_proxied" => GZIP_PROXIED,
        "keepalive_disable" => KEEPALIVE_DISABLE,
        "dav_methods" => DAV_METHODS,
        "userid_flags" => USERID_FLAGS,
        "imap_auth" => IMAP_AUTH,
        "pop3_auth" => POP3_AUTH,
        "smtp_auth" => SMTP_AUTH,
        _ => return None,
    })
}

pub fn bitmask_at(before: &[Directive], d: &Directive, masks: &[(&str, u32)], warnings: &mut Vec<String>) -> Result<u32, String> {
    let mask = |a: &str| masks.iter().find(|m| m.0.eq_ignore_ascii_case(a)).map(|m| m.1);
    let mut set = before.iter().filter(|b| b.name == d.name).flat_map(|b| &b.args).filter_map(|a| mask(a.as_str())).fold(0, |set, m| if set & m == 0 { set | m } else { set });
    for a in &d.args {
        let Some(m) = mask(a.as_str()) else { return Err(format!("invalid value \"{a}\"")) };
        if set & m == 0 { set |= m } else { warnings.push(format!("duplicate value \"{a}\" in {}", d.at)) }
    }
    Ok(set)
}

pub fn values(name: &str, args: &[String]) -> Result<Vec<String>, String> {
    let masks = masks(name).unwrap_or_default();
    args.iter().map(|a| masks.iter().find(|m| m.0.eq_ignore_ascii_case(a)).map(|m| m.0.to_string()).ok_or_else(|| format!("invalid value \"{a}\""))).collect()
}

pub fn mask(name: &str, args: &[String]) -> Result<u32, String> {
    let masks = masks(name).unwrap_or_default();
    args.iter().try_fold(0, |set, a| masks.iter().find(|m| m.0.eq_ignore_ascii_case(a)).map(|m| set | m.1).ok_or_else(|| format!("invalid value \"{a}\"")))
}

pub fn chosen(name: &str, args: &[String]) -> Result<Vec<String>, String> {
    let values = values(name, args)?;
    Ok(if values.iter().any(|v| v == "off") { Vec::new() } else { values })
}

pub fn duplicate_values(before: &[Directive], d: &Directive, warnings: &mut Vec<String>) {
    if let Some(masks) = masks(&d.name) { let _ = bitmask_at(before, d, masks, warnings); }
}
