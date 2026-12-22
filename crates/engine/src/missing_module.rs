use crate::check::{DATA_BLOCKS, inner_context, refusal_noting};
use crate::config::Directive;
use crate::directive_checks::{Refusal, nginx_command, nginx_named};
use crate::nginx_directives::Context;
use crate::unknown_variable::{in_http, in_stream, loaded};

const DYNAMIC: [&str; 4] = ["ngx_http_geoip_module", "ngx_http_image_filter_module", "ngx_http_xslt_filter_module", "ngx_stream_geoip_module"];

struct Place<'a> {
    name: &'a str,
    at: &'a str,
    refusal: Option<Refusal>,
}

fn refusal(d: &Directive, ctx: Context, absent: &[&str]) -> Option<Refusal> {
    let missing = |c: &&crate::nginx_directives::Directive| absent.contains(&c.module);
    if !nginx_named(&d.name).any(|c| missing(&c)) { return None }
    if nginx_named(&d.name).all(|c| missing(&c)) { return Some(Refusal::Unknown) }
    nginx_command(&d.name, ctx).filter(missing).map(|_| Refusal::NotAllowed)
}

fn places<'a>(block: &'a [Directive], ctx: Option<Context>, absent: &[&str], out: &mut Vec<Place<'a>>) {
    for d in block {
        out.push(Place { name: &d.name, at: &d.at, refusal: ctx.and_then(|c| refusal(d, c, absent)) });
        if let Some(inner) = d.block.as_deref() {
            let ctx = ctx.filter(|_| !DATA_BLOCKS.contains(&d.name.as_str())).and_then(|c| inner_context(c, &d.name));
            places(inner, ctx, absent, out);
            out.push(Place { name: "}", at: &d.end, refusal: None });
        }
    }
}

fn position(places: &[Place<'_>], error: &str) -> Option<usize> {
    let (message, at) = error.rsplit_once(" in ")?;
    let named = |p: &Place<'_>| p.at == at && message.contains(&format!("\"{}\"", p.name));
    places.iter().position(named).or_else(|| places.iter().position(|p| p.at == at))
}

fn unknown_variable(error: &str) -> bool {
    error.starts_with("unknown \"") && error.ends_with("\" variable")
}

pub fn first(main: &[Directive], error: Option<&str>, all_read: bool) -> Option<(String, Vec<String>)> {
    let absent: Vec<&str> = DYNAMIC.into_iter().filter(|m| !loaded(main, m.trim_start_matches("ngx_").trim_end_matches("_module"))).collect();
    let mut read = Vec::new();
    places(main, Some(Context::Main), &absent, &mut read);
    let before = |i: usize| error.is_none_or(|e| position(&read, e).is_none_or(|at| i <= at));
    let directive = read.iter().position(|p| p.refusal.is_some());
    let variable = || {
        if !all_read || error.is_some_and(|e| position(&read, e).is_none() && !unknown_variable(e) && !e.starts_with("no \"events\" section")) { return None }
        main.iter().enumerate().find_map(|(i, d)| {
            let block = d.block.as_deref()?;
            let found = match d.name.as_str() {
                "http" => in_http(&main[..i], block),
                "stream" => in_stream(&main[..i], block),
                _ => None,
            }?;
            Some((read.iter().position(|p| std::ptr::eq(p.at, d.end.as_str()))?, found))
        }).filter(|(_, found)| found.starts_with("unknown \"geoip_"))
    };
    let variable = variable().filter(|&(end, _)| error.is_none_or(|e| position(&read, e).is_none_or(|at| end < at)));
    let directive = directive.filter(|&i| before(i)).and_then(|i| Some((i, format!("{} in {}", read[i].refusal?.text(read[i].name), read[i].at))));
    let (at, found) = directive.into_iter().chain(variable).min_by_key(|&(i, _)| i)?;
    let mut warnings = Vec::new();
    refusal_noting(main, Context::Main, None, &mut warnings);
    warnings.retain(|w| position(&read, w).is_some_and(|i| i < at));
    Some((found, warnings))
}

#[cfg(test)]
mod tests {
    use crate::nginx_version::VERSIONS;
    use crate::report::tests::checked_at;

    fn refused(minor: &str, text: &str) -> Option<String> {
        checked_at(minor, text).error.map(|e| e.to_string().replace("/c/t.conf:", "t:"))
    }

    fn at_every_minor(cases: &[(&str, Option<&str>)]) {
        for v in VERSIONS {
            for (text, want) in cases { assert_eq!(refused(v.minor, text).as_deref(), *want, "{} {text}", v.minor) }
        }
    }

    const GEOIP: &str = "load_module modules/ngx_http_geoip_module.so;";

    #[test]
    fn a_directive_is_unknown_without_its_module() {
        for v in VERSIONS {
            for d in v.directives.iter().filter(|d| super::DYNAMIC.contains(&d.module)) {
                let text = format!("events {{ }}\n{} {{\n{} a;\n}}\n", if d.module.starts_with("ngx_stream") { "stream" } else { "http" }, d.name);
                assert_eq!(refused(v.minor, &text), Some(format!("unknown directive \"{}\" in t:3", d.name)), "{} {text}", v.minor);
            }
        }
        at_every_minor(&[("events { }\nimage_filter off;\n", Some("unknown directive \"image_filter\" in t:2"))]);
    }

    #[test]
    fn a_directive_of_the_other_protocol_is_not_allowed() {
        at_every_minor(&[
            (&format!("{GEOIP}\nstream {{\ngeoip_city /x;\n}}\nevents {{ }}\n"), Some("\"geoip_city\" directive is not allowed here in t:3")),
            ("load_module modules/ngx_stream_geoip_module.so;\nhttp {\ngeoip_city /x;\n}\nevents { }\n", Some("\"geoip_city\" directive is not allowed here in t:3")),
            ("load_module modules/ngx_stream_geoip_module.so;\nhttp {\ngeoip_proxy 10.0.0.1;\n}\nevents { }\n", Some("unknown directive \"geoip_proxy\" in t:3")),
        ]);
    }

    #[test]
    fn a_variable_is_unknown_without_its_module() {
        let unknown = Some("unknown \"geoip_city\" variable");
        at_every_minor(&[
            ("events { }\nhttp {\nserver { return 200 $geoip_city; }\n}\n", unknown),
            ("events { }\nstream {\nserver { listen 9000; return $geoip_city; }\n}\n", unknown),
            ("http {\nserver { return 200 $geoip_city; }\n}\n", unknown),
            ("load_module modules/ngx_stream_geoip_module.so;\nevents { }\nhttp {\nserver { return 200 $geoip_city; }\n}\n", unknown),
            (&format!("{GEOIP}\nevents {{ }}\nhttp {{\nserver {{ return 200 $geoip_city; }}\n}}\n"), None),
            ("events { }\nhttp {\nmap $uri $geoip_city { default 1; }\nserver { return 200 $geoip_city; }\n}\n", None),
        ]);
    }

    #[test]
    fn the_first_error_is_reported() {
        at_every_minor(&[
            ("events { }\nhttp {\nnosuch;\nimage_filter_sharpen 1;\n}\n", Some("unknown directive \"nosuch\" in t:3")),
            ("events { }\nhttp {\nimage_filter_sharpen 1;\nnosuch;\n}\n", Some("unknown directive \"image_filter_sharpen\" in t:3")),
            ("events { }\nhttp {\nroot /a;\nroot /b;\nxslt_types a;\n}\n", Some("\"root\" directive is duplicate in t:4")),
            ("events { }\nhttp {\nxslt_types a;\nroot /a;\nroot /b;\n}\n", Some("unknown directive \"xslt_types\" in t:3")),
            ("events { }\nhttp {\nserver { return 200 $geoip_city; }\nimage_filter_sharpen 1;\n}\n", Some("unknown directive \"image_filter_sharpen\" in t:4")),
            ("events { }\nhttp {\nserver { return 200 $geoip_city; }\n}\nstream {\ngeoip_city /x;\n}\n", Some("unknown \"geoip_city\" variable")),
            ("events { }\nhttp {\nserver { add_header a $nosuch; return 200 $geoip_city; }\n}\n", Some("unknown \"nosuch\" variable")),
            ("events { }\nhttp {\nserver { location /a { return 200 $geoip_city; }\nlocation /a { } }\n}\n", Some("duplicate location \"/a\" in t:4")),
            ("events { }\nhttp {\nimage_filter_sharpen 1;\n}\nerror_log \"a;\n", Some("unknown directive \"image_filter_sharpen\" in t:3")),
        ]);
    }

    #[test]
    fn a_module_an_unread_include_may_load_is_not_missed() {
        at_every_minor(&[
            ("include modules-enabled/a.conf;\nevents { }\nhttp {\nimage_filter_sharpen 1;\nserver { return 200 $geoip_city; }\n}\n", None),
            ("events { }\nhttp {\ninclude maps.conf;\nserver { return 200 $geoip_city; }\n}\n", None),
            ("events { }\nhttp {\ninclude maps.conf;\nxslt_types a;\n}\n", Some("unknown directive \"xslt_types\" in t:4")),
            ("image_filter_sharpen 1;\nserver { return 200 $geoip_city; }\n", None),
        ]);
    }

    #[test]
    fn the_warnings_before_the_refusal_are_kept() {
        for v in VERSIONS {
            let warned = |text: &str| checked_at(v.minor, text).warnings.iter().map(|w| w.to_string()).collect::<Vec<_>>();
            let suspicious = |name: &str, line: u32| format!("server name \"{name}\" has suspicious symbols in /c/t.conf:{line}");
            let variable = "events { }\nhttp {\nserver { server_name a/b; return 200 $geoip_city; }\nserver { server_name c/d; }\n}\n";
            assert_eq!(warned(variable), [suspicious("a/b", 3), suspicious("c/d", 4)], "{}", v.minor);
            let directive = "events { }\nhttp {\nserver { server_name a/b; }\nimage_filter_sharpen 1;\nserver { server_name c/d; }\n}\n";
            assert_eq!(warned(directive), [suspicious("a/b", 3)], "{}", v.minor);
        }
    }
}
