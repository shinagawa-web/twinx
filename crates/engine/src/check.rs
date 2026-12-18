use crate::config::{Directive, Notes};
use crate::directive_checks::{NOT_BUILT, Refusal, nginx_command, nginx_has, nginx_refusal, nginx_takes};
use crate::directive_notes::{not_implemented, unimplemented_note};
use crate::nginx_directives::Context;
use crate::twinx_directives::{TWINX_DIRECTIVES, in_version, twinx_has};

pub const DATA_BLOCKS: [&str; 5] = ["types", "map", "geo", "split_clients", "charset_map"];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub error: Option<String>,
    pub notes: Vec<(String, String)>,
}

pub fn check(main: &[Directive]) -> Checked {
    let mut notes = Notes::taking();
    let error = note_block(main, Some(Context::Main), &mut notes).and_then(|()| check_read(main, Some(Context::Main))).err();
    Checked { error, notes: notes.into_vec().into_iter().map(|n| (n.at, n.what)).collect() }
}

pub fn first_refusal(block: &[Directive], ctx: Context) -> Option<String> {
    block.iter().find_map(|d| {
        let refusal = nginx_refusal(&d.name, Some(ctx), d.args.len(), Some(d.block.is_some()));
        refusal.map(|r| format!("{} in {}", r.text(&d.name), d.at)).or_else(|| {
            let inner = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&d.name.as_str()))?;
            first_refusal(inner, inner_context(ctx, &d.name)?)
        })
    })
}

pub fn inner_context(ctx: Context, name: &str) -> Option<Context> {
    use Context::*;
    Some(match (ctx, name) {
        (Main, "events") => Events,
        (Main, "http") => Http,
        (Main, "stream") => Stream,
        (Main, "mail") => Mail,
        (Http, "server") => HttpServer,
        (Http, "upstream") => HttpUpstream,
        (HttpServer | HttpLocation, "location") => HttpLocation,
        (HttpServer, "if") => HttpServerIf,
        (HttpLocation, "if") => HttpLocationIf,
        (HttpLocation, "limit_except") => HttpLimitExcept,
        (Stream, "server") => StreamServer,
        (Stream, "upstream") => StreamUpstream,
        (Mail, "server") => MailServer,
        _ => return None,
    })
}

pub fn defined_variable(d: &Directive) -> Option<&str> {
    let arg = match d.name.as_str() {
        "perl_set" | "js_set" | "json_set" | "set_by_lua" | "set_by_lua_block" | "set_by_lua_file" => d.args.first(),
        _ => None,
    }?;
    let name = arg.strip_prefix('$')?;
    let name = name.strip_prefix('{').and_then(|n| n.strip_suffix('}')).unwrap_or(name);
    (!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).then_some(name)
}

pub fn refuse_unread(d: &Directive, ctx: Option<Context>) -> Result<(), String> {
    match nginx_refusal(&d.name, ctx, d.args.len(), None) {
        Some(r @ (Refusal::NotAllowed | Refusal::Arguments)) => Err(format!("{} in {}", r.text(&d.name), d.at)),
        Some(r @ Refusal::Unknown) if in_another_minor(&d.name) => Err(format!("{} in {}", r.text(&d.name), d.at)),
        _ => Ok(()),
    }
}

pub fn in_another_minor(name: &str) -> bool {
    !NOT_BUILT.contains(&name) && crate::nginx_version::VERSIONS.iter().any(|v| v.directives.iter().any(|d| d.name == name))
}

pub fn check_directive(d: &Directive, ctx: Context) -> Result<(), String> {
    let at = &d.at;
    let named = || TWINX_DIRECTIVES.iter().filter(|s| s.0 == d.name && in_version(&d.name));
    let spec = named().find(|s| s.1.contains(&ctx)).or_else(|| named().next());
    let n = d.args.len();
    let refuse = |r: Refusal| Err(format!("{} in {at}", r.text(&d.name)));
    let Some(&(_, contexts, min, max, block)) = spec else {
        return match nginx_has(&d.name) {
            true if !nginx_takes(&d.name, Some(ctx), n) => refuse(Refusal::Arguments),
            true => Err(format!("{} in {at}", not_implemented(&d.name))),
            false => refuse(Refusal::Unknown),
        };
    };
    if in_another_minor(&d.name) && let Some(r @ (Refusal::Unknown | Refusal::NotAllowed)) = nginx_refusal(&d.name, Some(ctx), n, None) { return refuse(r); }
    if !contexts.contains(&ctx) || (nginx_has(&d.name) && nginx_command(&d.name, ctx).is_none()) { return refuse(Refusal::NotAllowed); }
    if d.block.is_some() != block { return refuse(if block { Refusal::NoOpening } else { Refusal::NotTerminated }); }
    if n < min || n > max || !nginx_takes(&d.name, Some(ctx), n) { return refuse(Refusal::Arguments); }
    Ok(())
}

fn note_block(block: &[Directive], ctx: Option<Context>, notes: &mut Notes) -> Result<(), String> {
    for d in block {
        let name = &d.name;
        if twinx_has(name) {
            if let Some(inner) = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&name.as_str())) {
                note_block(inner, ctx.and_then(|c| inner_context(c, name)), notes)?;
            }
            continue;
        }
        note_unread(d, ctx, notes)?;
    }
    Ok(())
}

pub fn note_unread(d: &Directive, ctx: Option<Context>, notes: &mut Notes) -> Result<(), String> {
    let name = &d.name;
    refuse_unread(d, ctx)?;
    notes.note(&d.at, unimplemented_note(name));
    if let Some(var) = defined_variable(d) {
        notes.note(&d.at, format!("the value of ${var} (\"{name}\") is not known"));
    }
    if let (Some(inner), Some(inner_ctx)) = (d.block.as_deref(), ctx.and_then(|c| inner_context(c, name))) {
        note_inside(inner, Some(inner_ctx), notes)?;
    }
    Ok(())
}

pub fn note_inside(block: &[Directive], ctx: Option<Context>, notes: &mut Notes) -> Result<(), String> {
    for d in block {
        let name = &d.name;
        refuse_unread(d, ctx)?;
        notes.note(&d.at, unimplemented_note(name));
        if let (Some(inner), Some(inner_ctx)) = (d.block.as_deref(), ctx.and_then(|c| inner_context(c, name))) {
            note_inside(inner, Some(inner_ctx), notes)?;
        }
    }
    Ok(())
}

fn check_read(block: &[Directive], ctx: Option<Context>) -> Result<(), String> {
    for d in block.iter().filter(|d| twinx_has(&d.name)) {
        if let Some(ctx) = ctx { check_directive(d, ctx)?; }
        if let Some(inner) = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&d.name.as_str())) {
            check_read(inner, ctx.and_then(|c| inner_context(c, &d.name)))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Files, read_up_to_error};
    use std::path::{Path, PathBuf};

    fn d(name: &str, args: &[&str], block: Option<Vec<Directive>>, line: usize) -> Directive {
        Directive { name: name.into(), args: args.iter().map(|a| a.to_string()).collect(), block, at: format!("t.conf:{line}"), end: format!("t.conf:{line}") }
    }

    #[test]
    fn every_twinx_directive_has_a_context_and_a_count() {
        for s in TWINX_DIRECTIVES {
            assert!(s.2 <= s.3 && !s.1.is_empty(), "{}", s.0);
        }
    }

    #[test]
    fn a_directive_in_the_wrong_place_is_refused_with_its_line() {
        let tree = [d("events", &[], Some(vec![]), 1), d("http", &[], Some(vec![d("proxy_timeout", &["1s"], None, 3)]), 2)];
        assert_eq!(check(&tree).error.as_deref(), Some("\"proxy_timeout\" directive is not allowed here in t.conf:3"));
    }

    struct Included(&'static str);

    impl Files for Included {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            if path == Path::new("/c/a.conf") { Ok((self.0.as_bytes().to_vec(), ())) } else { Err(format!("open() \"{}\" failed", path.display())) }
        }

        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> {
            self.read(path).map(|(text, _)| crate::config::first(text, limit)).map_err(|_| crate::config::Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> {
            None
        }
    }

    fn reported(text: &str, included: &'static str) -> String {
        let (parsed, error) = read_up_to_error(text, Path::new("t"), Path::new("/c"), &Included(included));
        first_refusal(&parsed.directives, Context::Main).or(error).unwrap()
    }

    #[test]
    fn a_refused_directive_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("events { }\nnosuch\n 1\n;\nhttp {\n", "unknown directive \"nosuch\" in t:4"),
            ("nosuch {\n error_log \"a;\n", "unknown directive \"nosuch\" in t:1"),
            ("http {\n server {\n  listen 80;\n server {\n }\n}\n", "\"server\" directive is not allowed here in t:4"),
            ("http {\n upstream u {\n  server a;\n server {\n }\n}\n", "directive \"server\" is not terminated by \";\" in t:4"),
            ("events;\nhttp {\n", "directive \"events\" has no opening \"{\" in t:1"),
            ("http {\n sendfile on off;\n nosuch;\n", "invalid number of arguments in \"sendfile\" directive in t:2"),
            ("nosuch;\nerror_log \"a;\n", "unknown directive \"nosuch\" in t:1"),
            ("nosuch;\ninclude missing.conf;\n", "unknown directive \"nosuch\" in t:1"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
        assert_eq!(reported("http {\n include a.conf;\n}\n", "server {\n nosuch;\n ;\n"), "unknown directive \"nosuch\" in /c/a.conf:2");
    }

    #[test]
    fn a_syntax_error_stays_when_nothing_before_it_is_refused() {
        for (text, want) in [
            ("http {\n server {\n  listen 127.0.0.1:8080 ssl;\n }\n", "unexpected end of file, expecting \"}\" in t:5"),
            ("http {\n upstream u {\n", "unexpected end of file, expecting \"}\" in t:3"),
            ("http {\n map $uri $a {\n  nosuch 1;\n", "unexpected end of file, expecting \"}\" in t:4"),
            ("events { };\nerror_log \"a;\n", "unexpected \";\" in t:1"),
            ("events { };\nnosuch;\n", "unexpected \";\" in t:1"),
            ("nosuch 1\n", "unexpected end of file, expecting \";\" or \"}\" in t:2"),
            ("include missing.conf;\nnosuch;\n", "open() \"/c/missing.conf\" failed in t:1"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
        assert_eq!(reported("include a.conf;\nerror_log \"a;\n", "\n;\n"), "unexpected \";\" in /c/a.conf:2");
    }

    #[test]
    fn unread_directives_are_noted_in_order() {
        let loc = vec![d("content_by_lua_block", &[], Some(vec![]), 7), d("access_by_lua_file", &["x.lua"], None, 8)];
        let srv = vec![d("listen", &["127.0.0.1:8080"], None, 4), d("modsecurity", &["on"], None, 5), d("location", &["/"], Some(loc), 6)];
        let tree = [d("http", &[], Some(vec![d("more_set_headers", &["X: y"], None, 2), d("server", &[], Some(srv), 3)]), 1)];
        let checked = check(&tree);
        assert_eq!(checked.error, None);
        assert_eq!(checked.notes, [
            ("t.conf:2".to_string(), "unknown directive \"more_set_headers\", perhaps from a third-party module".to_string()),
            ("t.conf:5".to_string(), "unknown directive \"modsecurity\", perhaps from a third-party module".to_string()),
            ("t.conf:7".to_string(), "\"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run".to_string()),
            ("t.conf:8".to_string(), "\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run".to_string()),
        ]);
    }
}
