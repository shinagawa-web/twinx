use crate::check::{DATA_BLOCKS, defined_variable};
use crate::conf::stream::{check_stream_variables_with, named_captures, script_variables};
use crate::config::Directive;
use crate::nginx_version::since;

pub fn loaded(before: &[Directive], module: &str) -> bool {
    let file = format!("ngx_{module}_module.so");
    before.iter().filter(|d| d.name == "load_module").filter_map(|d| d.args.first()).any(|a| a.rsplit('/').next() == Some(&file))
}

fn builtin(name: &str, protocol: &str, geoip: bool) -> bool {
    crate::vars::nginx_has(name, protocol) && (geoip || !name.starts_with("geoip_"))
}

pub fn in_http(before: &[Directive], block: &[Directive]) -> Option<String> {
    let mut names = Vec::new();
    let filters = Filters { image: loaded(before, "http_image_filter"), xslt: loaded(before, "http_xslt_filter") };
    parsed(block, &filters, &mut names).ok()?;
    certificates(block, &mut names).ok()?;
    merged(block, &mut names).ok()?;
    first_unknown(before, block, names)
}

pub fn first_in_http(main: &[Directive], http: &Directive, error: String) -> String {
    if !crate::conf::unplaced(error.clone()).ends_with("\" variable") || !error.starts_with("unknown \"") { return error }
    let block = main.iter().position(|d| d.name == "http" && d.at == http.at).and_then(|i| Some((&main[..i], main[i].block.as_deref()?)));
    let Some(first) = block.and_then(|(before, block)| in_http(before, block)) else { return error };
    error.rsplit_once(" in ").map_or(first.clone(), |(_, at)| format!("{first} in {at}"))
}

pub fn in_filters_and_memcached(main: &[Directive], http: &Directive) -> Option<String> {
    let i = main.iter().position(|d| d.name == "http" && d.at == http.at)?;
    let (before, block) = (&main[..i], main[i].block.as_deref()?);
    let filters = Filters { image: loaded(before, "http_image_filter"), xslt: false };
    let mut names = Vec::new();
    filters_and_memcached(block, &filters, &mut names).ok()?;
    first_unknown(before, block, names)
}

fn filters_and_memcached<'a>(block: &'a [Directive], filters: &Filters, out: &mut Vec<&'a str>) -> Result<(), String> {
    for d in block.iter().filter(|d| !DATA_BLOCKS.contains(&d.name.as_str())) {
        if d.name == "memcached_pass" { used(d, out)? }
        filtered(d, filters, out)?;
        filters_and_memcached(d.block.as_deref().unwrap_or_default(), filters, out)?;
    }
    Ok(())
}

fn first_unknown(before: &[Directive], block: &[Directive], names: Vec<&str>) -> Option<String> {
    let mut known = Vec::new();
    defined(block, &mut known);
    let names = names.into_iter().map(|n| n.to_ascii_lowercase());
    let geoip = loaded(before, "http_geoip");
    names.into_iter().find(|n| !builtin(n, "http", geoip) && !known.contains(n)).map(|n| format!("unknown \"{n}\" variable"))
}

pub fn in_stream(before: &[Directive], block: &[Directive]) -> Option<String> {
    let geoip = loaded(before, "stream_geoip");
    let error = check_stream_variables_with(block, |n| builtin(n, "stream", geoip)).err()?;
    error.starts_with("unknown \"").then(|| crate::conf::unplaced(error))
}

fn defined(block: &[Directive], out: &mut Vec<String>) {
    for d in block {
        let var = match (d.name.as_str(), d.args.len()) {
            ("set" | "auth_request_set", _) | ("geo", 1) => d.args.first().and_then(|a| a.strip_prefix('$')),
            ("map" | "split_clients" | "geo", _) => d.args.get(1).and_then(|a| a.strip_prefix('$')),
            _ => defined_variable(d),
        };
        out.extend(var.map(str::to_ascii_lowercase));
        if d.name != "fastcgi_split_path_info" { d.args.iter().for_each(|a| named_captures(a, out)) }
        let inner = d.block.as_deref().unwrap_or_default();
        if DATA_BLOCKS.contains(&d.name.as_str()) { inner.iter().for_each(|e| named_captures(&e.name, out)) } else { defined(inner, out) }
    }
}

fn scripts<'a>(values: impl IntoIterator<Item = &'a String>, out: &mut Vec<&'a str>) -> Result<(), String> {
    values.into_iter().try_for_each(|v| script(v, out))
}

fn script<'a>(value: &'a str, out: &mut Vec<&'a str>) -> Result<(), String> {
    script_at(value, "", out)
}

fn script_at<'a>(value: &'a str, at: &'a str, out: &mut Vec<&'a str>) -> Result<(), String> {
    let mut found = Vec::new();
    script_variables(value, at, &mut found)?;
    out.extend(found.into_iter().map(|(name, _)| name));
    Ok(())
}

struct Filters {
    image: bool,
    xslt: bool,
}

fn parsed<'a>(block: &'a [Directive], filters: &Filters, out: &mut Vec<&'a str>) -> Result<(), String> {
    for d in block {
        used(d, out)?;
        filtered(d, filters, out)?;
        if !DATA_BLOCKS.contains(&d.name.as_str()) { parsed(d.block.as_deref().unwrap_or_default(), filters, out)? }
    }
    Ok(())
}

fn used<'a>(d: &'a Directive, out: &mut Vec<&'a str>) -> Result<(), String> {
    let a = &d.args;
    let first = a.first().map(String::as_str).unwrap_or_default();
    let whole = |v: Option<&'a String>| v.and_then(|v| v.strip_prefix('$'));
    match d.name.as_str() {
        "return" | "try_files" | "index" | "early_hints" | "client_body_early_read" => scripts(a, out),
        "add_header" | "add_trailer" | "set" | "auth_request_set" | "rewrite" => scripts(a.get(1), out),
        "error_page" | "expires" => scripts(a.last(), out),
        "root" | "alias" | "limit_rate" | "limit_rate_after" | "auth_basic" | "auth_basic_user_file" | "limit_req_zone" | "limit_conn_zone"
        | "split_clients" | "hash" | "secure_link" | "secure_link_md5" => script(first, out),
        "disable_symlinks" => a.iter().filter_map(|v| v.strip_prefix("from=")).try_for_each(|v| script(v, out)),
        "aio" => first.strip_prefix("threads=").map_or(Ok(()), |v| script(v, out)),
        "sub_filter" => scripts(a, out),
        "access_log" if first != "off" => {
            if !first.starts_with("syslog:") { script(first, out)? }
            a.iter().skip(2).filter_map(|v| v.strip_prefix("if=")).try_for_each(|v| script(v, out))
        }
        "log_format" if a.len() > 1 => {
            let start = 1 + usize::from(a[1].starts_with("escape="));
            scripts(&a[start..], out)
        }
        "map" => {
            script(first, out)?;
            let entries = d.block.iter().flatten().filter(|e| !matches!(e.name.as_str(), "hostnames" | "volatile" | "include"));
            entries.filter_map(|e| e.args.first()).try_for_each(|v| script(v, out))
        }
        "geo" if a.len() == 2 => { out.extend(whole(a.first())); Ok(()) }
        "charset" => { out.extend(whole(a.first())); Ok(()) }
        "json_set" => { out.extend(whole(a.get(1))); Ok(()) }
        "location" if a.len() == 1 && since("1.31") => { out.extend(whole(a.first())); Ok(()) }
        "memcached_pass" => { out.push("memcached_key"); Ok(()) }
        "sticky" => match first {
            "cookie" if a.len() > 1 => sticky_cookie(&a[1..], &d.at, out),
            "route" => { out.extend(a[1..].iter().filter_map(|v| v.strip_prefix('$'))); Ok(()) }
            "learn" => { out.extend(a[1..].iter().filter_map(|v| v.strip_prefix("create=$").or_else(|| v.strip_prefix("lookup=$")))); Ok(()) }
            _ => Ok(()),
        },
        "if" => condition(a, out),
        name => proxied(name, a, out),
    }
}

fn filtered<'a>(d: &'a Directive, filters: &Filters, out: &mut Vec<&'a str>) -> Result<(), String> {
    match d.name.as_str() {
        "image_filter" if filters.image => {
            crate::image_filter::refuse(&[], d)?;
            scripts(d.args.iter().skip(1), out)
        }
        "image_filter_jpeg_quality" | "image_filter_webp_quality" | "image_filter_sharpen" if filters.image => {
            crate::image_filter::refuse(&[], d)?;
            scripts(d.args.first(), out)
        }
        "xslt_param" | "xslt_string_param" if filters.xslt => scripts(d.args.get(1), out),
        "xslt_stylesheet" if filters.xslt => scripts(d.args.iter().skip(1), out),
        _ => Ok(()),
    }
}

pub fn sticky_cookie<'a>(args: &'a [String], at: &'a str, out: &mut Vec<&'a str>) -> Result<(), String> {
    let mut fixed: Vec<String> = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let script = ["domain=", "samesite="].into_iter().filter(|_| i > 0 && a.contains('$')).find_map(|k| Some((k, a.strip_prefix(k)?)));
        fixed.push(script.map_or_else(|| a.clone(), |(k, _)| format!("{k}$uri")));
        crate::upstream::StickyCookie::parse(&crate::vars::Names::default(), &fixed).map_err(|e| format!("{e} in {at}"))?;
        if let Some((_, value)) = script { script_at(value, at, out)? }
    }
    Ok(())
}

struct Certified<'a> {
    certs: Vec<&'a String>,
    keys: Vec<&'a String>,
    ssl: Option<&'a Directive>,
    rejects: bool,
}

fn certified(http: &[Directive]) -> impl Iterator<Item = Certified<'_>> {
    http.iter().filter(|d| d.name == "server").filter_map(|d| d.block.as_deref()).map(move |server| {
        let given = |name: &str| {
            let block = if server.iter().any(|d| d.name == name) { server } else { http };
            block.iter().filter(|d| d.name == name).collect::<Vec<_>>()
        };
        let values = |name: &str| given(name).into_iter().filter_map(|d| d.args.first()).collect();
        let on = |name: &str| given(name).pop().filter(|d| crate::conf::ssl::ssl_on(Some(d)));
        Certified { certs: values("ssl_certificate"), keys: values("ssl_certificate_key"), ssl: on("ssl"), rejects: on("ssl_reject_handshake").is_some() }
    })
}

pub fn certificate_error(http: &[Directive], end: &str) -> Option<String> {
    certified(http).find_map(|Certified { certs, keys, ssl, rejects }| {
        let Some(last) = certs.last() else {
            return ssl.filter(|_| !rejects).map(|d| format!("no \"ssl_certificate\" is defined for the \"ssl\" directive in {}", d.at))
        };
        if keys.len() < certs.len() {
            let last = crate::tls::shown(last.as_ref());
            return Some(match ssl {
                Some(d) if keys.is_empty() => format!("no \"ssl_certificate_key\" is defined for the \"ssl\" directive in {}", d.at),
                Some(d) => format!("no \"ssl_certificate_key\" is defined for certificate \"{last}\" and the \"ssl\" directive in {}", d.at),
                None => format!("no \"ssl_certificate_key\" is defined for certificate \"{last}\""),
            })
        }
        certs.into_iter().zip(keys).flat_map(|(cert, key)| [cert, key]).try_for_each(|v| script_at(v, end, &mut Vec::new())).err()
    })
}

fn certificates<'a>(http: &'a [Directive], out: &mut Vec<&'a str>) -> Result<(), String> {
    certified(http).try_for_each(|c| scripts(c.certs.into_iter().zip(c.keys).flat_map(|(cert, key)| [cert, key]), out))
}

fn condition<'a>(args: &'a [String], out: &mut Vec<&'a str>) -> Result<(), String> {
    let last = args.len().saturating_sub(1);
    let words = args.iter().enumerate().map(|(i, w)| {
        let w = if i == 0 { w.strip_prefix('(').unwrap_or(w) } else { w };
        if i == last { w.strip_suffix(')').unwrap_or(w) } else { w }
    });
    let words: Vec<&str> = words.filter(|w| !w.is_empty()).collect();
    match words[..] {
        [test, value] if test.starts_with('-') || test.starts_with("!-") => script(value, out),
        [var, ref rest @ ..] => {
            out.extend(var.strip_prefix('$'));
            match rest { ["=" | "!=", value] => script(value, out), _ => Ok(()) }
        }
        [] => Ok(()),
    }
}

fn proxied<'a>(name: &str, a: &'a [String], out: &mut Vec<&'a str>) -> Result<(), String> {
    let Some((module, rest)) = name.split_once('_').filter(|(m, _)| ["proxy", "fastcgi", "uwsgi", "scgi", "grpc", "tunnel"].contains(m)) else { return Ok(()) };
    let first = a.first().map(String::as_str).unwrap_or_default();
    match rest {
        "pass" | "cache_key" | "method" | "set_body" | "ssl_name" => script(first, out),
        "cache_bypass" | "no_cache" => scripts(a, out),
        "limit_rate" if since("1.27") => script(first, out),
        "ssl_certificate" | "ssl_certificate_key" if since("1.21") => script(first, out),
        "cache" | "bind" if first != "off" => script(first, out),
        "store" if !["on", "off"].contains(&first) => script(first, out),
        "redirect" | "cookie_domain" | "cookie_path" | "cookie_flags" if module == "proxy" && !["off", "default"].contains(&first) => scripts(a.iter().skip(usize::from(first.starts_with('~'))), out),
        _ => Ok(()),
    }
}

fn merged<'a>(http: &'a [Directive], out: &mut Vec<&'a str>) -> Result<(), String> {
    for name in ["proxy_set_header", "fastcgi_param", "uwsgi_param", "scgi_param", "grpc_set_header"] {
        for server in http.iter().filter(|d| d.name == "server").filter_map(|d| d.block.as_deref()) {
            if !server.iter().any(|d| d.name == name) { level(http, name, out)? }
            levels(server, name, out)?;
        }
    }
    Ok(())
}

fn level<'a>(block: &'a [Directive], name: &str, out: &mut Vec<&'a str>) -> Result<(), String> {
    scripts(block.iter().filter(|d| d.name == name).filter_map(|d| d.args.get(1)), out)
}

fn levels<'a>(block: &'a [Directive], name: &str, out: &mut Vec<&'a str>) -> Result<(), String> {
    level(block, name, out)?;
    block.iter().filter_map(|d| d.block.as_deref()).try_for_each(|b| levels(b, name, out))
}

#[cfg(test)]
mod tests {
    use crate::check::first_refusal;
    use crate::config::{read_up_to_error, tests::Mem};
    use crate::nginx_directives::Context;
    use crate::nginx_version::{NginxVersion, with};
    use std::path::Path;

    fn reported(minor: &str, text: &str) -> String {
        with(Some(NginxVersion::find(minor).unwrap()), || {
            let (parsed, error) = read_up_to_error(text, Path::new("t"), Path::new("/c"), &Mem(Vec::new()));
            first_refusal(&parsed.directives, Context::Main).or(error).unwrap()
        })
    }

    fn found(minor: &str, inner: &str) -> Option<String> {
        let error = reported(minor, &format!("http {{ {inner} }}\n}}\n"));
        if error == "unexpected \"}\" in t:2" { return None }
        Some(error.strip_prefix("unknown \"").and_then(|e| e.strip_suffix("\" variable")).unwrap_or(&error).to_string())
    }

    #[test]
    fn an_unknown_variable_in_an_image_filter_is_refused_without_a_syntax_error() {
        for v in crate::nginx_version::VERSIONS {
            let error = |module: &str, body: &str| {
                let text = format!("{module}events {{ }}\nhttp {{\n{body}\n}}\n");
                crate::report::tests::checked_at(v.minor, &text).error.map(|e| e.to_string())
            };
            let module = "load_module modules/ngx_http_image_filter_module.so;";
            for line in [
                "image_filter resize $nosuch 10;", "image_filter crop 10 a${NoSuch};", "image_filter rotate $nosuch;",
                "image_filter_jpeg_quality $nosuch;", "image_filter_webp_quality $nosuch;", "image_filter_sharpen $nosuch;",
            ] {
                let outer = [line.to_string(), format!("server {{ {line} }}")].into_iter().filter(|_| !line.starts_with("image_filter "));
                for body in outer.chain([format!("server {{ location / {{ {line} }} }}")]) {
                    assert_eq!(error(module, &body).as_deref(), Some("unknown \"nosuch\" variable"), "{} {body}", v.minor);
                }
            }
            let nosuch = "image_filter_sharpen $nosuch;";
            for (body, expected) in [
                (format!("server {{ server_name a; {nosuch} }} server {{ server_name a; }}"), Some("unknown \"nosuch\" variable")),
                (format!("server {{ location /a {{ {nosuch} }} location /a {{ }} }}"), Some("duplicate location \"/a\" in /c/t.conf:3")),
                ("server { location / { image_filter resize $w $h; set $w 1; } } map $uri $h { }".to_string(), None),
                ("server { location ~ ^/(?<w>.)(.) { image_filter resize $w $2; } }".to_string(), None),
            ] {
                assert_eq!(error(module, &body).as_deref(), expected, "{} {body}", v.minor);
            }
        }
    }

    #[test]
    fn an_unknown_variable_in_an_image_filter_is_refused_beside_a_mask_that_matches_no_file() {
        let server = "server { location / { image_filter_sharpen $nosuch; } }";
        for v in crate::nginx_version::VERSIONS {
            let error = |http: &str, after: &str| {
                let text = format!("load_module modules/ngx_http_image_filter_module.so;\nevents {{ }}\nhttp {{\n{http}\n}}\n{after}\n");
                with(Some(v), || crate::report::tests::checked_uploaded(&text, vec![("/etc/nginx/modules/ngx_http_image_filter_module.so", "")])).error.map(|e| e.to_string())
            };
            let nosuch = Some("unknown \"nosuch\" variable");
            for (http, after, expected) in [
                (format!("include /d/*.conf; {server}"), "", nosuch),
                (server.replace("location /", "include /d/*.conf; location /"), "", nosuch),
                (server.to_string(), "include /d/*.conf;", nosuch),
                (format!("include /d/*.conf; map $uri $nosuch {{ }} {server}"), "", None),
                (format!("include /d/a.conf; {server}"), "", None),
            ] {
                assert_eq!(error(&http, after).as_deref(), expected, "{} {http} {after}", v.minor);
            }
        }
    }

    fn alone(minor: &str, http: &str, location: &str) -> Option<String> {
        let text = format!("events {{ }}\nhttp {{\n{http}\nserver {{\nlocation / {{\n{location}\n}}\n}}\n}}\n");
        crate::report::tests::checked_at(minor, &text).error.map(|e| e.to_string())
    }

    #[test]
    fn an_upstream_limit_rate_with_a_variable_is_refused_before_1_27_without_a_syntax_error() {
        for minor in MINORS {
            let old = crate::nginx_version::NginxVersion::find(minor).unwrap().minor < "1.27";
            for module in ["proxy", "fastcgi", "uwsgi", "scgi"] {
                let invalid = Some(format!("\"{module}_limit_rate\" directive invalid value in /c/t.conf:6"));
                let error = |value: &str| alone(minor, "", &format!("{module}_limit_rate {value};"));
                if old { assert_eq!(error("$rate"), invalid, "{minor} {module}") }
                assert_eq!(error("$uri"), if old { invalid } else { None }, "{minor} {module}");
                assert_eq!(error("1k"), None, "{minor} {module}");
            }
        }
    }

    #[test]
    fn memcached_pass_needs_the_key_and_takes_no_variables_without_a_syntax_error() {
        for minor in MINORS {
            for (http, location, expected) in [
                ("", "memcached_pass 127.0.0.1:11211;", Some("unknown \"memcached_key\" variable")),
                ("", "if ($arg_a) { memcached_pass 127.0.0.1:11211; }", Some("unknown \"memcached_key\" variable")),
                ("upstream u { server 127.0.0.1:1; }", "memcached_pass u;", Some("unknown \"memcached_key\" variable")),
                ("", "memcached_pass 127.0.0.1:11211; add_header X $nosuch;", Some("unknown \"memcached_key\" variable")),
                ("", "add_header X $nosuch; memcached_pass 127.0.0.1:11211;", Some("unknown \"nosuch\" variable")),
                ("", "set $memcached_key $uri; memcached_pass 127.0.0.1:11211;", None),
                ("map $uri $Memcached_Key { default a; }", "memcached_pass 127.0.0.1:11211;", None),
                ("", "memcached_pass 127.0.0.1;", Some("no port in upstream \"127.0.0.1\" in /c/t.conf:6")),
                ("", "memcached_pass $uri;", Some("no port in upstream \"$uri\" in /c/t.conf:6")),
                ("", "set $memcached_key a; memcached_pass $uri;", Some("no port in upstream \"$uri\" in /c/t.conf:6")),
                ("", "set $memcached_key a; memcached_pass $nosuch;", Some("no port in upstream \"$nosuch\" in /c/t.conf:6")),
                ("", "set $memcached_key a; memcached_pass a$uri;", Some("no port in upstream \"a$uri\" in /c/t.conf:6")),
                ("upstream $uri { server 127.0.0.1:1; }", "set $memcached_key a; memcached_pass $uri;", None),
                ("", "set $memcached_key a; memcached_pass unix:/a$uri;", None),
            ] {
                assert_eq!(alone(minor, http, location).as_deref(), expected, "{minor} {http} {location}");
            }
        }
    }

    #[test]
    fn a_memcached_key_may_be_in_a_file_that_was_not_given() {
        let server = "server { location / { include /d/key.conf; memcached_pass 127.0.0.1:11211; } }";
        let text = format!("events {{ }}\nhttp {{\n{server}\n}}\n");
        assert_eq!(crate::report::tests::checked_uploaded(&text, Vec::new()).error, None);
    }

    #[test]
    fn the_first_of_two_unknown_variables_in_nginx_order_is_named() {
        let module = "load_module modules/ngx_http_image_filter_module.so;";
        for v in crate::nginx_version::VERSIONS {
            for (body, first) in [
                ("server { location / { image_filter_sharpen $a; } location /b { return 200 $b; } }", "a"),
                ("server { location /b { return 200 $b; } location / { image_filter_sharpen $a; } }", "b"),
                ("server { location / { image_filter_sharpen $a; charset $b; } }", "a"),
                ("server { proxy_set_header X $a; location / { return 200 $b; } }", "b"),
                ("server { return 200 $b; } map $a $x { default 1; }", "b"),
                ("server { location /a { return 200 $a; } location /b { return 200 $b; } }", "a"),
            ] {
                let text = format!("{module}events {{ }}\nhttp {{\n{body}\n}}\nstream {{ nosuch 1; }}\n");
                let error = crate::report::tests::checked_at(v.minor, &text).error.map(|e| e.to_string());
                assert_eq!(error, Some(format!("unknown \"{first}\" variable")), "{} {body}", v.minor);
            }
        }
    }

    #[test]
    fn an_unknown_variable_in_a_closed_http_comes_before_a_later_syntax_error() {
        for line in [
            "limit_rate $nosuch", "limit_rate_after ${NoSuch}", "expires modified $nosuch", "aio threads=$nosuch", "disable_symlinks on from=$nosuch",
            "return 200 a$nosuch", "set $a $nosuch", "rewrite ^ /$nosuch", "root /$nosuch", "index a $nosuch", "try_files $uri /$nosuch", "error_page 404 /$nosuch",
            "add_header X $nosuch", "access_log /a/$nosuch", "access_log /a combined if=$nosuch", "auth_basic $nosuch", "sub_filter a $nosuch", "charset $nosuch",
            "if ($nosuch) { }", "if ($uri = $nosuch) { }", "if (-f $nosuch) { }", "if ( $nosuch ~ a$ ) { }",
            "proxy_pass http://$nosuch", "proxy_cache_bypass $uri $nosuch", "proxy_redirect ~a$ $nosuch", "fastcgi_pass $nosuch",
            "proxy_set_header X $nosuch", "fastcgi_param X $nosuch", "grpc_set_header X $nosuch",
        ] {
            for minor in ["1.18", "1.31"] {
                assert_eq!(found(minor, &format!("server {{ location / {{ {line}{} }} }}", if line.ends_with("{ }") { "" } else { ";" })).as_deref(), Some("nosuch"), "{minor} {line}");
            }
        }
        for line in ["log_format f escape=json '$uri $nosuch';", "map $nosuch $a { }", "map $uri $a { b $nosuch; }", "geo $nosuch $a { }", "split_clients $nosuch $a { * b; }",
            "limit_req_zone $nosuch zone=a:1m rate=1r/s;", "upstream u { hash $nosuch; server 127.0.0.1:1; }", "proxy_set_header X $nosuch; server { }",
            "server { fastcgi_split_path_info ^(?<nosuch>a)(b)$; return 200 $nosuch; }"] {
            assert_eq!(found("1.31", line).as_deref(), Some("nosuch"), "{line}");
        }
    }

    #[test]
    fn a_defined_or_unread_variable_leaves_the_syntax_error() {
        for inner in [
            "server { limit_rate $arg_a; return 200 $a; set $A 1; }", "map $uri $a { ~(?<b>x) 1; } server { return 200 $a$b; }",
            "server { server_name ~^(?<n>.+)$; return 200 $n$1; }", "server { location ~ (?P<n>a) { return 200 $n; } }",
            "server { location / { auth_request_set $a $upstream_http_x; add_header X $a; } }", "geo $g { } split_clients $uri $s { * a; } server { return 200 $g$s; }",
            "server { if ($uri ~ $nosuch) { } }", "proxy_set_header X $nosuch;", "proxy_set_header X $nosuch; server { proxy_set_header Y $uri; }",
            "server { fastcgi_index $nosuch; }", "server { add_header $nosuch a; }",
        ] {
            assert_eq!(found("1.31", inner), None, "{inner}");
        }
        assert_eq!(found("1.18", "server { location $nosuch { } }"), None);
        assert_eq!(found("1.31", "server { location $nosuch { } }").as_deref(), Some("nosuch"));
        assert_eq!(found("1.18", "server { proxy_ssl_certificate $nosuch; }"), None);
        assert_eq!(reported("1.31", "http {\n server { limit_rate $nosuch; }\n"), "unexpected end of file, expecting \"}\" in t:3");
    }

    const MINORS: [&str; 14] = ["1.18", "1.19", "1.20", "1.21", "1.22", "1.23", "1.24", "1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"];

    #[test]
    fn a_geoip_variable_is_unknown_without_its_module() {
        for minor in MINORS {
            for (block, module, other) in [("http { server { return 200 $geoip_city; } }", "http", "stream"), ("stream { server { listen 1; return $geoip_city; } }", "stream", "http")] {
                let after = |load: &str| reported(minor, &format!("{load}{block}\n}}\n"));
                let load = |protocol: &str| format!("load_module modules/ngx_{protocol}_geoip_module.so; ");
                assert_eq!(after(""), "unknown \"geoip_city\" variable", "{minor} {block}");
                assert_eq!(after(&load(other)), "unknown \"geoip_city\" variable", "{minor} {block}");
                assert_eq!(after(&load(module)), "unexpected \"}\" in t:2", "{minor} {block}");
            }
            assert_eq!(found(minor, "map $uri $geoip_city { default 1; } server { return 200 $geoip_city; }"), None, "{minor}");
        }
    }

    #[test]
    fn an_upstream_limit_rate_takes_variables_since_1_27() {
        for minor in MINORS {
            for module in ["proxy", "fastcgi", "uwsgi", "scgi"] {
                let line = |rest: &str| found(minor, &format!("server {{ {module}_limit_rate {rest}; }}"));
                let invalid = Some(format!("\"{module}_limit_rate\" directive invalid value in t:1"));
                let old = crate::nginx_version::NginxVersion::find(minor).unwrap().minor < "1.27";
                assert_eq!(line("$nosuch"), if old { invalid.clone() } else { Some("nosuch".into()) }, "{minor} {module}");
                assert_eq!(line("$uri"), if old { invalid.clone() } else { None }, "{minor} {module}");
                assert_eq!(line("1x"), invalid, "{minor} {module}");
                assert_eq!(line("1k"), None, "{minor} {module}");
                assert_eq!(line(&format!("1k; {module}_limit_rate $nosuch")), Some(format!("\"{module}_limit_rate\" directive is duplicate in t:1")), "{minor} {module}");
            }
        }
    }

    #[test]
    fn a_variable_certificate_is_read_for_each_server_after_the_other_directives() {
        for minor in MINORS {
            for (inner, name) in [
                ("server { ssl_certificate $a; ssl_certificate_key $b; }", Some("a")),
                ("server { ssl_certificate c.pem; ssl_certificate_key $b; }", Some("b")),
                ("server { ssl_certificate $uri; ssl_certificate $a; ssl_certificate_key $b; ssl_certificate_key $c; }", Some("b")),
                ("server { ssl_certificate $a; ssl_certificate_key $b; proxy_set_header X $c; }", Some("a")),
                ("server { ssl_certificate $a; ssl_certificate_key $b; return 200 $c; }", Some("c")),
                ("ssl_certificate_key $b; server { ssl_certificate $uri; }", Some("b")),
                ("ssl_certificate $a; ssl_certificate_key $b; server { ssl_certificate c.pem; ssl_certificate_key k.pem; }", None),
                ("ssl_certificate $a; ssl_certificate_key $b;", None),
                ("server { ssl_certificate_key $b; }", None),
                ("server { ssl_certificate $uri; ssl_certificate_key $uri; ssl_certificate_key $b; }", None),
            ] {
                assert_eq!(found(minor, inner).as_deref(), name, "{minor} {inner}");
            }
        }
    }

    #[test]
    fn the_domain_and_samesite_of_a_sticky_cookie_are_looked_up() {
        for minor in ["1.29", "1.30", "1.31"] {
            for (args, name) in [
                ("s domain=.$a samesite=$b", Some("a")), ("s samesite=$b domain=$a", Some("b")), ("s expires=1h samesite=$b", Some("b")),
                ("s path=/$a", None), ("$a path=/", None), ("s domain=$host samesite=lax", None), ("s domain=$a path=", Some("\"sticky\" directive no value for \"path\" in t:1")), ("s domain=$a other", Some("unknown parameter \"other\" in t:1")),
                ("s domain=a$ samesite=bad", Some("invalid variable name in t:1")), ("s domain=$a samesite=bad", Some("\"sticky\" directive invalid \"samesite\" parameter value in t:1")),
                ("s expires=x", Some("\"sticky\" directive invalid \"expires\" parameter value in t:1")), ("s; sticky cookie s expires=x", Some("\"sticky\" directive is duplicate in t:1")),
            ] {
                assert_eq!(found(minor, &format!("upstream u {{ server 127.0.0.1:1; sticky cookie {args}; }}")).as_deref(), name, "{minor} {args}");
            }
        }
    }

    #[test]
    fn variables_of_a_loaded_image_or_xslt_filter_are_looked_up() {
        for minor in MINORS {
            for (module, line, name) in [
                ("image", "image_filter rotate $a", Some("a")), ("image", "image_filter resize 1 $a", Some("a")), ("image", "image_filter crop $a $b", Some("a")),
                ("image", "image_filter_jpeg_quality $a", Some("a")), ("image", "image_filter_webp_quality $a", Some("a")), ("image", "image_filter_sharpen $a", Some("a")),
                ("image", "image_filter rotate 90", None),
                ("xslt", "xslt_param p $a", Some("a")), ("xslt", "xslt_string_param p $a", Some("a")), ("xslt", "xslt_param $a p", None), ("xslt", "xslt_stylesheet /s.xsl p=$a", Some("a")),
            ] {
                let http = format!("http {{ server {{ location / {{ {line}; }} }} }}\n}}\n");
                let expected = name.map_or("unexpected \"}\" in t:2".to_string(), |n| format!("unknown \"{n}\" variable"));
                assert_eq!(reported(minor, &format!("load_module modules/ngx_http_{module}_filter_module.so; {http}")), expected, "{minor} {line}");
                assert_eq!(reported(minor, &http), "unexpected \"}\" in t:2", "{minor} {line}");
            }
        }
    }

    #[test]
    fn a_bad_value_of_a_loaded_image_filter_comes_before_a_later_syntax_error() {
        for minor in MINORS {
            for (line, want) in [
                ("image_filter resize 0 $a", "invalid parameter \"0\""), ("image_filter $a", "invalid parameter \"$a\""), ("image_filter other $a", "invalid parameter \"other\""),
                ("image_filter rotate 45", "invalid parameter \"45\""), ("image_filter resize a$ 0", "invalid variable name"), ("image_filter resize 1", "invalid parameter \"resize\""),
                ("image_filter_buffer x", "\"image_filter_buffer\" directive invalid value"), ("image_filter_buffer 1m; image_filter_buffer x", "\"image_filter_buffer\" directive is duplicate"),
                ("image_filter_jpeg_quality 0", "invalid value \"0\""), ("image_filter_sharpen a$", "invalid variable name"),
            ] {
                let http = format!("http {{ server {{ location / {{ {line}; }} }} }}\n}}\n");
                assert_eq!(reported(minor, &format!("load_module modules/ngx_http_image_filter_module.so; {http}")), format!("{want} in t:1"), "{minor} {line}");
                assert_eq!(reported(minor, &http), "unexpected \"}\" in t:2", "{minor} {line}");
            }
        }
    }

    #[test]
    fn a_certificate_without_a_key_or_with_a_bad_variable_comes_before_a_later_syntax_error() {
        let keyless = |cert: &str| Some(format!("no \"ssl_certificate_key\" is defined for certificate \"{cert}\""));
        let invalid = Some("invalid variable name in t:1".to_string());
        for minor in MINORS {
            for (inner, want) in [
                ("server { ssl_certificate a; }", keyless("a")),
                ("server { ssl_certificate a; ssl_certificate b$; ssl_certificate_key k; }", keyless("b$")),
                ("ssl_certificate a; server { }", keyless("a")),
                ("ssl_certificate a;", None),
                ("server { ssl_certificate a; proxy_buffers 1 4k; location /a { } location /a { } }", keyless("a")),
                ("server { ssl_certificate a$; ssl_certificate_key k; }", invalid.clone()),
                ("server { ssl_certificate $uri; ssl_certificate_key k$; proxy_buffers 1 4k; }", invalid.clone()),
                ("server { ssl_certificate ${a; ssl_certificate_key k; }", Some("the closing bracket in \"a\" variable is missing in t:1".into())),
                ("server { ssl_certificate a$; ssl_certificate_key k; connection_pool_size 64k; }", Some("the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t:1".into())),
            ] {
                assert_eq!(found(minor, inner), want, "{minor} {inner}");
            }
        }
        for minor in &MINORS[..7] {
            for (inner, want) in [
                ("server { ssl on; ssl_certificate a; }", Some("no \"ssl_certificate_key\" is defined for the \"ssl\" directive in t:1")),
                ("ssl on; server { ssl_certificate a; ssl_certificate b; ssl_certificate_key k; }", Some("no \"ssl_certificate_key\" is defined for certificate \"b\" and the \"ssl\" directive in t:1")),
                ("server { ssl on; }", Some("no \"ssl_certificate\" is defined for the \"ssl\" directive in t:1")),
                ("server { ssl off; }", None),
            ] {
                assert_eq!(found(minor, inner).as_deref(), want, "{minor} {inner}");
            }
        }
    }

    #[test]
    fn variables_are_looked_up_in_order_after_the_other_errors_of_the_block() {
        assert_eq!(found("1.31", "server { proxy_set_header X $one; location / { return 200 $two; } add_header X $three; }").as_deref(), Some("two"));
        assert_eq!(found("1.31", "server { limit_rate $nosuch; location /a { } location /a { } }").as_deref(), Some("duplicate location \"/a\" in t:1"));
        assert!(found("1.31", "server { listen 443 ssl; limit_rate $nosuch; }").unwrap().starts_with("no \"ssl_certificate\" is defined"));
    }

    #[test]
    fn an_unknown_variable_in_a_closed_stream_comes_before_a_later_syntax_error() {
        let stream = |minor, inner: &str| reported(minor, &format!("stream {{ {inner} }}\n}}\n"));
        for minor in ["1.18", "1.26", "1.31"] {
            assert_eq!(stream(minor, "server { listen 1; return $nosuch; }"), "unknown \"nosuch\" variable");
            assert_eq!(stream(minor, "map $nosuch $a { } server { listen 1; return $a; }"), "unknown \"nosuch\" variable");
            assert_eq!(stream(minor, "map $remote_addr $a { } server { listen 1; return $a; }"), "unexpected \"}\" in t:2");
        }
        assert_eq!(stream("1.26", "server { listen 1; return $nosuch; } server { listen 2; }"), "no handler for server in t:1");
        assert!(stream("1.31", "server { listen 1 ssl; return $nosuch; }").starts_with("no \"ssl_certificate\" is defined"));
    }
}
