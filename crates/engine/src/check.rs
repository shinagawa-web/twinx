use crate::config::{Directive, Notes};
use crate::directive_checks::{Refusal, nginx_has, nginx_refusal, nginx_takes};
use crate::directive_notes::{not_implemented, unimplemented_note};
use crate::nginx_directives::Context;
use crate::twinx_directives::{TWINX_DIRECTIVES, twinx_has};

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
        "perl_set" | "js_set" | "set_by_lua" | "set_by_lua_block" | "set_by_lua_file" => d.args.first(),
        _ => None,
    }?;
    let name = arg.strip_prefix('$')?;
    let name = name.strip_prefix('{').and_then(|n| n.strip_suffix('}')).unwrap_or(name);
    (!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).then_some(name)
}

pub fn refuse_unread(d: &Directive, ctx: Option<Context>) -> Result<(), String> {
    match nginx_refusal(&d.name, ctx, d.args.len(), None) {
        Some(r @ (Refusal::NotAllowed | Refusal::Arguments)) => Err(format!("{} in {}", r.text(&d.name), d.at)),
        _ => Ok(()),
    }
}

pub fn check_directive(d: &Directive, ctx: Context) -> Result<(), String> {
    let at = &d.at;
    let named = || TWINX_DIRECTIVES.iter().filter(|s| s.0 == d.name);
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
    if !contexts.contains(&ctx) { return refuse(Refusal::NotAllowed); }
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

    fn d(name: &str, args: &[&str], block: Option<Vec<Directive>>, line: usize) -> Directive {
        Directive { name: name.into(), args: args.iter().map(|a| a.to_string()).collect(), block, at: format!("t.conf:{line}") }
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
