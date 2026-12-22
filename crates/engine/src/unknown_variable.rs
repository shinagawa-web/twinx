use crate::check::{DATA_BLOCKS, defined_variable};
use crate::conf::stream::{check_stream_variables, named_captures, script_variables};
use crate::config::Directive;
use crate::nginx_version::since;

pub fn in_http(block: &[Directive]) -> Option<String> {
    let mut names = Vec::new();
    parsed(block, &mut names).ok()?;
    merged(block, &mut names).ok()?;
    let mut known = Vec::new();
    defined(block, &mut known);
    let names = names.into_iter().map(|n| n.to_ascii_lowercase());
    names.into_iter().find(|n| !crate::vars::nginx_has(n, "http") && !known.contains(n)).map(|n| format!("unknown \"{n}\" variable"))
}

pub fn in_stream(block: &[Directive]) -> Option<String> {
    let error = check_stream_variables(block).err()?;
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
    let mut found = Vec::new();
    script_variables(value, "", &mut found)?;
    out.extend(found.into_iter().map(|(name, _)| name));
    Ok(())
}

fn parsed<'a>(block: &'a [Directive], out: &mut Vec<&'a str>) -> Result<(), String> {
    for d in block {
        used(d, out)?;
        if !DATA_BLOCKS.contains(&d.name.as_str()) { parsed(d.block.as_deref().unwrap_or_default(), out)? }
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
            "route" => { out.extend(a[1..].iter().filter_map(|v| v.strip_prefix('$'))); Ok(()) }
            "learn" => { out.extend(a[1..].iter().filter_map(|v| v.strip_prefix("create=$").or_else(|| v.strip_prefix("lookup=$")))); Ok(()) }
            _ => Ok(()),
        },
        "if" => condition(a, out),
        name => proxied(name, a, out),
    }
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
