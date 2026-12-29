use std::path::Path;

use crate::conf::cache::{place_default, written_paths};
use crate::conf::merge::{core_merge_error, merge_error};
use crate::conf::same_locations;
use crate::config::{Directive, Note, NoteKind, Notes};
use crate::directive_checks::{NOT_BUILT, Refusal, nginx_command, nginx_has, nginx_named, nginx_refusal, nginx_takes};
use crate::host::Host;
use crate::nginx_directives::Args;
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

pub type Server<'a> = Option<(&'a dyn Host, &'a Path)>;

pub fn first_refusal(block: &[Directive], ctx: Context) -> Option<String> {
    refusal_noting(block, ctx, None, &mut Vec::new())
}

pub fn refusal_noting(block: &[Directive], ctx: Context, server: Server, warnings: &mut Vec<String>) -> Option<String> {
    let first = refusal_in(block, ctx, block, &mut Vec::new(), Some(server), warnings);
    let read = block.iter().take_while(|d| d.block.is_none() || !d.end.is_empty()).count().min(first.as_ref().map_or(block.len(), |f| f.0));
    if let Some((host, prefix)) = server.filter(|_| ctx == Context::Main) && let Some((earlier, read_warnings)) = read_refusal(&block[..read], host, prefix) {
        if earlier.is_some() {
            *warnings = read_warnings;
            return earlier;
        }
        add_missing(warnings, read_warnings);
    }
    if let Some((host, prefix)) = server.filter(|_| ctx == Context::Main && first.as_ref().is_none_or(|f| f.0 == read)) && let Some(earlier) = open_refusal(&block[..block.len().min(read + 1)], first.as_ref().map(|f| f.1.as_str()), host, prefix) {
        let (earlier, read_warnings) = earlier;
        if earlier.is_some() {
            *warnings = read_warnings;
            return earlier;
        }
        add_missing(warnings, read_warnings);
    }
    if let Some((host, prefix)) = server.filter(|_| ctx == Context::Main) && let Some((i, error)) = &first && !block[*i].end.is_empty() {
        if let Some((earlier, read_warnings)) = closed_refusal(&block[..=*i], Some(error.as_str()).filter(|_| !ends_refused(block, *i)), host, prefix) {
            *warnings = read_warnings;
            return Some(earlier);
        }
    }
    first.map(|(_, error)| error)
}

fn ends_refused(main: &[Directive], i: usize) -> bool {
    refusal_in(&main[..=i], Context::Main, main, &mut Vec::new(), None, &mut Vec::new()).is_none()
}

fn closed_refusal(main: &[Directive], first: Option<&str>, host: &dyn Host, prefix: &Path) -> Option<(String, Vec<String>)> {
    let (last, before) = main.split_last().filter(|(last, _)| last.block.is_some())?;
    let main: Vec<Directive> = match first {
        Some(first) => up_to(main, crate::place::cut(first)?.1).0.iter().map(closed).collect(),
        None => before.iter().cloned().chain([Directive { end: OPEN.into(), ..last.clone() }]).collect(),
    };
    let (error, mut read) = read_declaring(&main, host, prefix)?;
    let error = error.filter(|e| on_own_line(&main, e))?;
    read.retain(|w| !w.ends_with(OPEN));
    let mut warnings = Vec::new();
    if let Some((_, at)) = crate::place::cut(&error) { refusal_in(&up_to(&main, at).0, Context::Main, &main, &mut Vec::new(), None, &mut warnings); }
    add_missing(&mut warnings, read);
    Some((error, warnings))
}

fn read_declaring(main: &[Directive], host: &dyn Host, prefix: &Path) -> Option<(Option<String>, Vec<String>)> {
    let mut main = main.to_vec();
    let mut declared = std::collections::BTreeSet::new();
    loop {
        let read = read_refusal(&main, host, prefix)?;
        let unknown = read.0.as_deref().and_then(|e| e.strip_prefix("unknown \"")?.strip_suffix("\" variable")).map(str::to_string);
        let Some(name) = unknown.filter(|n| declared.len() < 64 && declared.insert(n.clone())) else { return Some(read) };
        let Some(block) = main.last_mut().filter(|d| d.name == "http" || d.name == "stream").and_then(|d| d.block.as_mut()) else { return Some(read) };
        block.push(Directive { name: "geo".into(), args: vec![format!("${name}")], block: Some(Vec::new()), at: OPEN.into(), end: OPEN.into() });
    }
}

fn add_missing(warnings: &mut Vec<String>, read: Vec<String>) {
    let missing: Vec<String> = read.into_iter().filter(|w| !warnings.contains(w)).collect();
    warnings.extend(missing);
}

pub(crate) fn placed(warning: &str) -> bool {
    crate::place::line(warning).is_some()
}

const OPEN: &str = "the end of an open block";

fn closed(d: &Directive) -> Directive {
    let open = d.block.is_some() && d.end.is_empty();
    let unserved = open && d.name == "upstream" && !inside(d).iter().any(|s| s.name == "server");
    let server = unserved.then(|| Directive { name: "server".into(), args: vec!["127.0.0.1:1".into()], block: None, at: OPEN.into(), end: OPEN.into() });
    let block = d.block.as_ref().map(|b| b.iter().map(closed).chain(server).collect());
    let end = if open { OPEN.into() } else { d.end.clone() };
    Directive { block, end, ..d.clone() }
}

fn up_to(block: &[Directive], at: &str) -> (Vec<Directive>, bool) {
    let mut read = Vec::new();
    for d in block {
        let (inner, stopped) = up_to(inside(d), at);
        if stopped {
            read.push(Directive { block: Some(inner), end: String::new(), ..d.clone() });
            return (read, true);
        }
        if d.at == at { return (read, true) }
        read.push(d.clone());
    }
    (read, false)
}

fn open_refusal(main: &[Directive], first: Option<&str>, host: &dyn Host, prefix: &Path) -> Option<(Option<String>, Vec<String>)> {
    main.last().filter(|d| d.block.is_some() && d.end.is_empty())?;
    let read = first.and_then(crate::place::cut).map_or_else(|| main.to_vec(), |(_, at)| up_to(main, at).0);
    let main: Vec<Directive> = read.iter().map(closed).collect();
    let (error, mut warnings) = read_declaring(&main, host, prefix)?;
    warnings.retain(|w| !w.ends_with(OPEN));
    let error = error.filter(|e| on_own_line(&main, e));
    if error.is_none() {
        warnings.retain(|w| placed(w));
        let open = main.last().filter(|d| d.name == "http" || d.name == "stream");
        warnings.extend(open.and_then(|d| crate::conf::hash::numbers_and_maps(host, inside(d)).ok()).into_iter().flatten());
    }
    Some((error, warnings))
}

fn on_own_line(main: &[Directive], error: &str) -> bool {
    const AT_END: [&str; 10] = ["\"ssl_protocols\" must enable TLSv1.3 for the ", "no \"ssl_certificate\" is defined for ", "no \"ssl_certificate_key\" is defined for ", "no servers in upstream", "resolving names at run time requires upstream", "duplicate location \"", "no handler for server", "unknown mail protocol for server", "no \"auth_http\" is defined for server", "no resolver defined to resolve names at run time"];
    if error.starts_with("could not build map_hash, ") { return !main.iter().any(|d| holds(d, &|d| d.name == "map" && d.end == OPEN)) }
    let Some((message, at)) = crate::place::cut(error) else { return false };
    if at == OPEN || AT_END.iter().any(|m| message.starts_with(m)) { return false }
    let looked_up = message.starts_with("host not found in upstream \"") || message.starts_with("no port in upstream \"");
    let unended = message.ends_with(" is defined for server");
    let placed = |d: &Directive| d.at == at && (!looked_up || d.name == "server" && d.block.is_none()) && !(unended && d.end == OPEN);
    main.iter().any(|d| holds(d, &|d| placed(d) || !looked_up && d.end == at))
}

fn undeclared_pools(main: &[Directive]) -> Vec<Directive> {
    fn used<'a>(block: &'a [Directive], out: &mut std::collections::BTreeSet<&'a str>) {
        for d in block {
            if d.name == "aio" { out.extend(d.args.first().and_then(|a| a.strip_prefix("threads="))) }
            used(inside(d), out);
        }
    }
    let mut names = std::collections::BTreeSet::new();
    used(main, &mut names);
    let declared = |name: &str| main.iter().any(|d| d.name == "thread_pool" && d.args.first().is_some_and(|a| a == name));
    names.into_iter().filter(|name| !declared(name)).map(|name| Directive { name: "thread_pool".into(), args: vec![name.into(), "threads=1".into()], block: None, at: String::new(), end: String::new() }).collect()
}

fn read_refusal(before: &[Directive], host: &dyn Host, prefix: &Path) -> Option<(Option<String>, Vec<String>)> {
    if before.is_empty() { return None }
    const STOP: &str = "the end of what is read";
    let stop = Directive { name: "worker_priority".into(), args: vec!["stop".into()], block: None, at: STOP.into(), end: String::new() };
    let main: Vec<Directive> = before.iter().cloned().chain([stop]).chain(undeclared_pools(before)).collect();
    let (answer, notes) = crate::conf::check(&main, prefix, host, Vec::new());
    let refused = answer.err()?;
    if !refused.error.ends_with(STOP) { return Some((Some(refused.error), refused.warnings)) }
    let noted = notes.into_iter().find_map(|n| match n.kind {
        NoteKind::Refused { error } => Some(format!("{error} in {}", n.at)),
        _ => None,
    });
    Some((noted, refused.warnings))
}

pub fn earliest(main: &[Directive], error: String) -> String {
    let Some((_, first)) = refusal_in(main, Context::Main, main, &mut Vec::new(), None, &mut Vec::new()) else { return error };
    fn places<'a>(block: &'a [Directive], out: &mut Vec<&'a str>) {
        for d in block { out.push(&d.at); places(d.block.as_deref().unwrap_or_default(), out) }
    }
    let mut all = Vec::new();
    places(main, &mut all);
    let line = |e: &str| crate::place::cut(e).and_then(|(_, at)| all.iter().position(|a| *a == at));
    if line(&error).zip(line(&first)).is_some_and(|(e, f)| e < f || e == f && first.starts_with("unknown directive \"")) { error } else { first }
}

fn holds(d: &Directive, found: &dyn Fn(&Directive) -> bool) -> bool {
    found(d) || inside(d).iter().any(|i| holds(i, found))
}

fn unknown_in_http(main: &[Directive], server: Server) -> Option<(String, Vec<String>)> {
    let mut warnings = Vec::new();
    let first = refusal_noting(main, Context::Main, server, &mut warnings).filter(|e| e.starts_with("unknown directive \""))?;
    let (_, at) = crate::place::cut(&first)?;
    main.iter().any(|d| d.name == "http" && holds(d, &|d| d.at == at)).then_some((first, warnings))
}

fn before_unknown_variable(main: &[Directive], server: Server) -> Option<(String, Vec<String>)> {
    let (host, prefix) = server?;
    let (i, _) = refusal_in(main, Context::Main, main, &mut Vec::new(), Some(server), &mut Vec::new())?;
    if !ends_refused(main, i) { return None }
    closed_refusal(&main[..=i], None, host, prefix)
}

pub fn before_later(main: &[Directive], error: &str, server: Server) -> Option<(String, Vec<String>)> {
    if error.starts_with("unknown \"") && error.ends_with("\" variable") { return unknown_in_http(main, server).or_else(|| before_unknown_variable(main, server)) }
    let (message, at) = crate::place::cut(error)?;
    let position = |found: &dyn Fn(&Directive) -> bool| main.iter().position(|d| holds(d, found));
    let named = |d: &Directive| d.at == at && message.contains(&format!("\"{}\"", d.name));
    let later = if message.starts_with("unknown thread pool \"") { main.len() } else { position(&named).or_else(|| position(&|d| d.at == at))? };
    let mut warnings = Vec::new();
    refusal_noting(&main[..later], Context::Main, server, &mut warnings).map(|first| (first, warnings))
}

pub fn warnings_before(main: &[Directive], error: &str, (host, prefix): (&dyn Host, &Path)) -> Option<Vec<String>> {
    let (_, at) = crate::place::cut(error)?;
    let later = main.iter().position(|d| holds(d, &|d| d.at == at))?;
    let mut warnings = Vec::new();
    refusal_noting(&up_to(&main[..=later], at).0, Context::Main, Some((host, prefix)), &mut warnings);
    Some(warnings)
}

fn refusal_in(block: &[Directive], ctx: Context, main: &[Directive], defaults: &mut Vec<(String, usize)>, ends: Option<Server>, warnings: &mut Vec<String>) -> Option<(usize, String)> {
    block.iter().enumerate().find_map(|(i, d)| {
        let refusal = nginx_refusal(&d.name, Some(ctx), d.args.len(), Some(d.block.is_some()));
        refusal.map(|r| format!("{} in {}", r.text(&d.name), d.at)).or_else(|| {
            let refusal = crate::listen::listen_refusal(d, ctx);
            if ctx == Context::HttpServer && d.name == "listen" { listen_warnings(d, refusal.as_deref(), warnings) }
            refusal
        }).or_else(|| bad_value(&block[..i], d, ctx)).or_else(|| bad_module_value(&block[..i], d, ctx, main)).or_else(|| duplicate(&block[..i], d, ctx, defaults)).or_else(|| {
            warnings_at(block, i, ctx, warnings);
            let inner = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&d.name.as_str()))?;
            refusal_in(inner, inner_context(ctx, &d.name)?, main, defaults, ends, warnings).map(|(_, error)| error)
        }).or_else(|| ends.and_then(|server| at_block_end(&block[..i], d, ctx, server))).map(|error| (i, error))
    })
}

fn listen_warnings(d: &Directive, refusal: Option<&str>, warnings: &mut Vec<String>) {
    let params = &d.args[1..];
    let read = match (crate::listen::http_listening(params, &d.at), refusal) {
        (Ok(_), None) => params.len(),
        (Err((i, e)), Some(refusal)) if e == refusal => i,
        _ => return,
    };
    warnings.extend(params[..read].iter().filter_map(|a| crate::listen::superseded(a, &d.at)));
}

fn warnings_at(block: &[Directive], i: usize, ctx: Context, warnings: &mut Vec<String>) {
    use Context::*;
    let (before, d) = (&block[..i], &block[i]);
    let stream = matches!(ctx, Stream | StreamServer | StreamUpstream);
    let mail = matches!(ctx, Mail | MailServer);
    let mut warn = |message: String| warnings.push(format!("{message} in {}", d.at));
    match d.name.as_str() {
        "ssl" if crate::units::flag(d).is_ok() => warn("the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead".into()),
        "send_lowat" | "fastcgi_send_lowat" | "proxy_send_lowat" | "tunnel_send_lowat" if crate::units::size(&d.args[0]).is_ok() => warn(format!("\"{}\" is not supported, ignored", d.name)),
        "proxy_downstream_buffer" | "proxy_upstream_buffer" if crate::units::size(&d.args[0]).is_ok() => warn(format!("the \"{}\" directive is deprecated, use the \"proxy_buffer_size\" directive instead", d.name)),
        "server_name" if !mail => d.args.iter().take_while(|n| crate::server_name::invalid(n).is_none()).filter(|n| n.contains('/')).for_each(|n| warn(format!("server name \"{n}\" has suspicious symbols"))),
        "index" => d.args.iter().rev().skip(1).filter(|a| a.starts_with('/')).for_each(|_| warn("only the last index in \"index\" directive should be absolute".into())),
        "allow" | "deny" | "set_real_ip_from" => warnings.extend(crate::geo::low_bits(&d.args[0], &d.at)),
        "addition_types" | "sub_filter_types" | "gzip_types" | "charset_types" | "ssi_types" => warnings.extend(crate::conf::filter::duplicate_types("text/html", block, i)),
        n if n.ends_with("ssl_protocols") => { let _ = crate::tls_names::protocols_at(before, d, warnings); }
        _ if matches!(ctx, HttpUpstream | StreamUpstream) => {
            let redefined = crate::conf::upstream::balancing_redefined(&block[..=i], stream);
            warnings.extend(redefined.into_iter().filter(|w| w.ends_with(&format!(" in {}", d.at))));
        }
        _ => match crate::conf::http2::obsolete(d) {
            Some(w) => warnings.push(w),
            None => crate::conf::bitmask::duplicate_values(before, d, warnings),
        },
    }
}

fn at_block_end(before: &[Directive], d: &Directive, ctx: Context, server: Server) -> Option<String> {
    let block = d.block.as_deref().filter(|_| ctx == Context::Main && !d.end.is_empty())?;
    match d.name.as_str() {
        "http" => core_merge_error(block).map(|e| format!("{e} in {}", d.end))
            .or_else(|| crate::unknown_variable::certificate_error(block, &d.end))
            .or_else(|| merge_error(block, &d.end, &mut default_temps(block, &d.end, server)))
            .or_else(|| servers(block).find_map(|s| same_locations(s.block.as_deref()?).err()))
            .or_else(|| uncertified(block))
            .or_else(|| crate::unknown_variable::in_http(before, block)),
        "stream" => at_stream_end(block).or_else(|| crate::unknown_variable::in_stream(before, block)),
        "mail" => at_mail_end(block),
        _ => None,
    }
}

fn default_temps<'a>(http: &[Directive], end: &'a str, server: Server<'a>) -> impl FnMut(&str) -> Option<String> + 'a {
    let mut placed = server.and_then(|(host, prefix)| Some((host, prefix, written_paths(host, prefix, http)?)));
    move |module| {
        let (host, prefix, paths) = placed.as_mut()?;
        place_default(paths, *host, prefix, module, Some(end)).err()
    }
}

fn servers(block: &[Directive]) -> impl Iterator<Item = &Directive> {
    block.iter().filter(|s| s.name == "server")
}

fn inside(d: &Directive) -> &[Directive] {
    d.block.as_deref().unwrap_or_default()
}

fn named(block: &[Directive], names: &[&str]) -> bool {
    block.iter().any(|d| names.contains(&d.name.as_str()) || d.block.as_deref().is_some_and(|b| named(b, names)))
}

const CERTIFYING: [&str; 3] = ["ssl_certificate", "ssl_reject_handshake", "ssl"];

fn no_certificate(mode: &str, at: &str) -> String {
    format!("no \"ssl_certificate\" is defined for the \"{mode}\" directive in {at}")
}

struct PlainListen<'a> {
    host: String,
    port: u16,
    ssl: bool,
    at: &'a str,
}

fn plain_listens(server: &Directive) -> Option<Vec<PlainListen<'_>>> {
    let listens: Vec<_> = server.block.as_deref()?.iter().filter(|l| l.name == "listen").map(|l| {
        let (first, rest) = l.args.split_first()?;
        if !rest.iter().all(|a| ["ssl", "http2", "proxy_protocol"].contains(&a.as_str())) { return None }
        let (host, port) = first.rsplit_once(':').unwrap_or(("*", first));
        let host = match host { "*" => "0.0.0.0".to_string(), _ => host.parse::<core::net::Ipv4Addr>().ok().map(|a| a.to_string()).filter(|a| a == host)? };
        let port = port.parse::<u16>().ok().filter(|p| *p > 0 && p.to_string() == port)?;
        Some(PlainListen { host, port, ssl: rest.iter().any(|a| a == "ssl"), at: &l.at })
    }).collect::<Option<_>>()?;
    (!listens.is_empty()).then_some(listens)
}

fn distinct_listens(block: &[Directive]) -> Option<Vec<(&Directive, Vec<PlainListen<'_>>)>> {
    let read: Vec<_> = servers(block).map(|s| Some((s, plain_listens(s)?))).collect::<Option<_>>()?;
    let mut seen = std::collections::HashSet::new();
    read.iter().flat_map(|(_, listens)| listens).all(|l| seen.insert((&l.host, l.port))).then_some(())?;
    Some(read)
}

fn at_stream_end(block: &[Directive]) -> Option<String> {
    use crate::nginx_version::before;
    let read = if before("1.25") { distinct_listens(block)? } else { Vec::new() };
    if before("1.27") {
        if !servers(block).all(|s| named(inside(s), &["listen"])) { return None }
        let unhandled = servers(block).find(|s| !named(inside(s), &["proxy_pass", "return", "pass"]));
        if let Some(s) = unhandled { return Some(format!("no handler for server in {}", s.at)) }
    }
    if !before("1.25") { return uncertified(block) }
    if named(block, &CERTIFYING) { return None }
    read.iter().find_map(|(_, listens)| listens.iter().rfind(|l| l.ssl)).map(|l| no_certificate("listen ... ssl", l.at))
}

fn at_mail_end(block: &[Directive]) -> Option<String> {
    let read = distinct_listens(block)?;
    let known = |port: u16| crate::mail::Protocol::by_port(port).is_some();
    let unknown = read.iter().find(|(s, listens)| !named(inside(s), &["protocol"]) && !listens.iter().any(|l| known(l.port)));
    if let Some((s, _)) = unknown { return Some(format!("unknown mail protocol for server in {}", s.at)) }
    if named(block, &CERTIFYING) { return None }
    let uncertified = read.iter().find_map(|(s, listens)| {
        if let Some(l) = listens.iter().rfind(|l| l.ssl) { return Some(no_certificate("listen ... ssl", l.at)) }
        let given = inside(s).iter().chain(block).find(|d| d.name == "starttls")?;
        ["on", "only"].contains(&given.args.first()?.as_str()).then(|| no_certificate("starttls", &given.at))
    });
    uncertified.or_else(|| {
        if block.iter().any(|d| d.name == "auth_http") { return None }
        let (s, _) = read.iter().find(|(s, _)| !named(inside(s), &["auth_http"]))?;
        Some(format!("no \"auth_http\" is defined for server in {}", s.at))
    })
}

fn uncertified(block: &[Directive]) -> Option<String> {
    if named(block, &CERTIFYING) { return None }
    let mut ports: Vec<(u16, Vec<(String, &str, bool)>)> = Vec::new();
    for server in servers(block) {
        for PlainListen { host, port, ssl, .. } in plain_listens(server)? {
            let at = ports.iter().position(|(p, _)| *p == port).unwrap_or_else(|| { ports.push((port, Vec::new())); ports.len() - 1 });
            match ports[at].1.iter_mut().find(|(h, _, _)| *h == host) {
                Some(addr) => addr.2 |= ssl,
                None => ports[at].1.push((host, &server.at, ssl)),
            }
        }
    }
    let (_, at, _) = ports.iter().flat_map(|(_, addrs)| addrs).find(|(_, _, ssl)| *ssl)?;
    Some(no_certificate("listen ... ssl", at))
}

fn bad_value(before: &[Directive], d: &Directive, ctx: Context) -> Option<String> {
    use crate::units::{flag, millis, num, offset, seconds, size, word};
    use Context::*;
    if !matches!(ctx, Http | HttpServer | HttpLocation | HttpServerIf | HttpLocationIf | HttpLimitExcept) { return None }
    let a = d.args.first()?;
    let invalid = |ok: bool| (!ok).then(|| format!("\"{}\" directive invalid value in {}", d.name, d.at));
    let among = |words: &[&str]| word(a, &words.iter().map(|w| (*w, ())).collect::<Vec<_>>()).err().map(|e| format!("{e} in {}", d.at));
    let unresolved = |s: &str| crate::template::Template::<()>::parse_with(s, |_| Ok(()));
    let refused = |e: String| crate::units::at(d, e);
    let found = match d.name.as_str() {
        "client_max_body_size" => invalid(offset(a).is_ok()),
        "client_body_buffer_size" | "sendfile_max_chunk" | "postpone_output" => invalid(size(a).is_ok()),
        "client_body_timeout" | "client_header_timeout" | "send_timeout" | "lingering_time" | "lingering_timeout" => invalid(millis(a).is_ok()),
        "keepalive_timeout" => invalid(millis(a).is_ok() && d.args.get(1).is_none_or(|h| seconds(h).is_ok())),
        "keepalive_requests" | "max_ranges" => num(a).is_err().then(|| format!("\"{}\" directive invalid number in {}", d.name, d.at)),
        "sendfile" | "tcp_nopush" | "tcp_nodelay" | "etag" | "absolute_redirect" | "server_name_in_redirect" | "port_in_redirect" | "merge_slashes"
        | "chunked_transfer_encoding" | "ignore_invalid_headers" | "underscores_in_headers" | "msie_padding" | "reset_timedout_connection" => flag(d).err().map(|e| format!("{e} in {}", d.at)),
        "server_tokens" => among(&["off", "on", "build"]),
        "if_modified_since" => among(&["off", "exact", "before"]),
        "lingering_close" => among(&["off", "on", "always"]),
        "proxy_limit_rate" | "fastcgi_limit_rate" | "uwsgi_limit_rate" | "scgi_limit_rate" if crate::nginx_version::before("1.27") => invalid(size(a).is_ok()),
        "limit_rate" | "limit_rate_after" | "proxy_limit_rate" | "fastcgi_limit_rate" | "uwsgi_limit_rate" | "scgi_limit_rate" => unresolved(a).and_then(|t| crate::units::size_template(a, t)).err().map(refused),
        "expires" => crate::conf::http::expires(&d.args, unresolved).err().map(refused),
        "disable_symlinks" => crate::conf::http::disable_symlinks(&d.args, unresolved).err().map(refused),
        "large_client_header_buffers" | "client_header_buffer_size" | "connection_pool_size" => crate::units::header_buffers(d).err().map(refused),
        "keepalive_disable" => crate::conf::bitmask::values(&d.name, &d.args).err().map(refused),
        "autoindex_format" => crate::autoindex::Format::parse(a).err().map(refused),
        "aio" => match a.strip_prefix("threads=") {
            Some(pool) => unresolved(pool).err().map(refused),
            None => invalid(["on", "off", "threads"].contains(&a.as_str())),
        },
        _ => return None,
    };
    crate::conf::once(before, d).err().or(found)
}

fn bad_module_value(before: &[Directive], d: &Directive, ctx: Context, main: &[Directive]) -> Option<String> {
    match d.name.as_str() {
        "sticky" if ctx == Context::HttpUpstream => crate::conf::once(before, d).and_then(|()| match d.args.split_first() {
            Some((kind, args)) if kind == "cookie" => crate::unknown_variable::sticky_cookie(args, &d.at, &mut Vec::new()),
            _ => Ok(()),
        }).err(),
        name if name.starts_with("image_filter") && crate::unknown_variable::loaded(main, "http_image_filter") => crate::image_filter::refuse(before, d).err(),
        _ => None,
    }
}

fn duplicate(before: &[Directive], d: &Directive, ctx: Context, defaults: &mut Vec<(String, usize)>) -> Option<String> {
    match d.name.as_str() {
        "root" | "alias" => {
            let b = before.iter().find(|b| b.name == "root" || b.name == "alias")?;
            let earlier = if b.name == d.name { String::new() } else { format!(", \"{}\" directive was specified earlier", b.name) };
            Some(format!("\"{}\" directive is duplicate{earlier} in {}", d.name, d.at))
        }
        "listen" if ctx == Context::HttpServer => {
            let server = before.as_ptr() as usize;
            let addr = default_listen(&d.args)?;
            if defaults.iter().any(|(a, s)| *a == addr && *s != server) { return Some(format!("a duplicate default server for {addr} in {}", d.at)) }
            defaults.push((addr, server));
            None
        }
        _ => None,
    }
}

fn default_listen(args: &[String]) -> Option<String> {
    let (first, rest) = args.split_first()?;
    if !rest.iter().any(|a| a == "default_server" || a == "default") { return None }
    if !rest.iter().all(|a| ["default_server", "default", "ssl", "http2", "proxy_protocol"].contains(&a.as_str())) { return None }
    let (host, port) = first.rsplit_once(':').unwrap_or(("*", first));
    let host = match host { "*" => "0.0.0.0".to_string(), _ => host.parse::<core::net::Ipv4Addr>().ok().map(|a| a.to_string()).filter(|a| a == host)? };
    let port = port.parse::<u16>().ok().filter(|p| *p > 0 && p.to_string() == port)?;
    Some(format!("{host}:{port}"))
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
    if d.name.ends_with("ssl_certificate_key") && crate::tls::on_token(&d.args[0]) { return Err(format!("\"{}\" value \"{}\" is not supported by twinx: it needs a key in a PKCS#11 token in {at}", d.name, d.args[0])); }
    Ok(())
}

fn note_block(block: &[Directive], ctx: Option<Context>, notes: &mut Notes) -> Result<(), String> {
    for (i, d) in block.iter().enumerate() {
        let name = &d.name;
        if twinx_has(name) {
            if let Some(inner) = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&name.as_str())) {
                note_block(inner, ctx.and_then(|c| inner_context(c, name)), notes)?;
            }
            continue;
        }
        note_unread(d, ctx, notes)?;
        crate::image_filter::refuse(&block[..i], d)?;
        refuse_unread_flag(block, i)?;
    }
    Ok(())
}

pub fn refuse_unread_flag(block: &[Directive], i: usize) -> Result<(), String> {
    let d = &block[i];
    let flag_slot = |n: &crate::nginx_directives::Directive| n.module == "ngx_http_xslt_filter_module" && matches!(n.args, Args::Flag);
    if d.args.len() != 1 || !nginx_named(&d.name).any(flag_slot) { return Ok(()); }
    if block[..i].iter().any(|b| b.name == d.name) { return Err(format!("\"{}\" directive is duplicate in {}", d.name, d.at)); }
    crate::units::flag(d).map(|_| ()).map_err(|e| format!("{e} in {}", d.at))
}

fn unimplemented(d: &Directive) -> Note {
    let kind = if nginx_has(&d.name) { NoteKind::Plain } else { NoteKind::Unknown { name: d.name.clone() } };
    Note { kind, ..Note::new(&d.at, unimplemented_note(&d.name)) }
}

pub fn note_unread(d: &Directive, ctx: Option<Context>, notes: &mut Notes) -> Result<(), String> {
    let name = &d.name;
    refuse_unread(d, ctx)?;
    notes.push(unimplemented(d));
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
        notes.push(unimplemented(d));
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
    fn an_error_at_the_end_of_http_comes_before_a_later_directive_that_is_refused() {
        let image = "load_module modules/ngx_http_image_filter_module.so; ";
        for v in crate::nginx_version::VERSIONS {
            let error = |text: &str| crate::report::tests::checked_at(v.minor, text).error.map(|e| e.to_string().replace("/c/t.conf:", "t:"));
            for (module, inner, want) in [
                (image, "image_filter_sharpen $nosuch;", "unknown \"nosuch\" variable"),
                ("", "server { listen 443 ssl; ssl_certificate a$; ssl_certificate_key k; }", "invalid variable name in t:3"),
                ("", "server { return 200 $nosuch; }", "unknown \"nosuch\" variable"),
                ("", "server { location /a { } location /a { } }", "duplicate location \"/a\" in t:2"),
                ("", "server { proxy_buffers 2 4k; proxy_buffer_size 64k; }", "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer in t:3"),
                ("", "server { proxy_cache nosuch; }", "\"proxy_cache\" zone \"nosuch\" is unknown in t:3"),
                ("", "server { listen 443 ssl; }", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:2"),
            ] {
                for later in ["nosuch 1;", "proxy_pass http://a;", "worker_processes 1 2;"] {
                    assert_eq!(error(&format!("{module}events {{ }} http {{\n{inner}\n}}\n{later}\n")).as_deref(), Some(want), "{} {inner} {later}", v.minor);
                }
            }
            for (text, want) in [
                ("events { }\nhttp {\nserver { return 200 $uri; }\n}\nnosuch 1;\n", "unknown directive \"nosuch\" in t:5"),
                ("events { }\nnosuch 1;\nhttp {\nserver { return 200 $nosuch; }\n}\n", "unknown directive \"nosuch\" in t:2"),
                ("events { }\nhttp {\nserver { return 200 $nosuch; }\n}\nstream {\nproxy_pass a;\n}\n", "unknown \"nosuch\" variable"),
            ] {
                assert_eq!(error(text).as_deref(), Some(want), "{} {text}", v.minor);
            }
        }
    }

    #[test]
    fn an_error_at_the_line_of_a_directive_comes_before_any_later_error() {
        let shared = "invalid session cache \"shared:a\" in t:3";
        for v in crate::nginx_version::VERSIONS {
            for (http, want) in [
                ("server { access_log /a.log nosuch; }", "unknown log format \"nosuch\" in t:3"),
                ("access_log /a.log m;\nlog_format m x;", "unknown log format \"m\" in t:3"),
                ("ssl_session_cache shared:a;", shared),
                ("server { proxy_pass http://no.invalid; }", "\"proxy_pass\" directive is not allowed here in t:3"),
                ("server { location / { proxy_pass http://no.invalid; } }", "host not found in upstream \"no.invalid\" in t:3"),
                ("aio threads=nosuch; ssl_session_cache shared:a;", shared),
            ] {
                for later in ["nosuch 1;", "worker_processes 1 2;", "}", "error_log \"a;"] {
                    let text = format!("events {{ }}\nhttp {{\n{http}\n}}\n{later}\n");
                    let report = crate::nginx_version::with(Some(v), || crate::report::tests::checked_unresolved(&text, Vec::new(), &["no.invalid".to_string()]));
                    assert_eq!(report.error.map(|e| e.to_string().replace("/c/t.conf:", "t:")).as_deref(), Some(want), "{} {text}", v.minor);
                }
            }
            for (later, want) in [("nosuch 1;", "unknown directive \"nosuch\" in t:5"), ("}", "unexpected \"}\" in t:5"), ("", "unknown thread pool \"p\" in t:3")] {
                let error = crate::report::tests::checked_at(v.minor, &format!("events {{ }}\nhttp {{\naio threads=p;\n}}\n{later}\n")).error;
                assert_eq!(error.map(|e| e.to_string().replace("/c/t.conf:", "t:")).as_deref(), Some(want), "{} {later}", v.minor);
            }
        }
    }

    #[test]
    fn an_error_at_its_own_line_comes_before_one_at_the_end_of_the_same_block() {
        let key = "e".repeat(62);
        let map = format!("map_hash_bucket_size 32;\nmap $host $x {{\n{key} 1;\n}}");
        let hash = "could not build map_hash, you should increase map_hash_bucket_size: 64";
        let buffers = "server {\nlisten 8080;\nproxy_buffer_size 64k;\nproxy_buffers 2 4k;\n}";
        for v in crate::nginx_version::VERSIONS {
            let said = |text: &str| crate::report::tests::checked_at(v.minor, &format!("events {{ }}\n{text}")).error.map(|e| e.to_string().replace("/c/t.conf:", "t:"));
            for (block, want) in [
                ("http {\nserver { listen 8080; return 200 $nosuch; }\ngeo $ $net { default no; }\n}".to_string(), "invalid variable name \"$\" in t:4"),
                ("http {\nserver {\nlisten 8080;\nreturn 200 $nosuch;\nif ($) { }\n}\n}".into(), "invalid condition \"$\" in t:6"),
                ("stream {\nlog_format f $nosuch;\nserver {\nlisten 9000;\nreturn a;\naccess_log /tmp/a.log f buffer=0;\n}\n}".into(), "invalid buffer size \"0\" in t:7"),
                (format!("http {{\n{buffers}\n{map}\n}}"), hash),
                (format!("http {{\n{map}\nif_modified_since bad;\n}}"), hash),
                (format!("stream {{\nlog_format f $nosuch;\n{}\nserver {{ listen 9000; return a; }}\n}}", map.replace("$host", "$remote_addr")), hash),
            ] {
                for later in ["", "nosuch 1;", "}", "error_log \"a;"] {
                    assert_eq!(said(&format!("{block}\n{later}\n")).as_deref(), Some(want), "{} {block} {later}", v.minor);
                }
            }
            assert_eq!(said(&format!("http {{\n{map}\nroot }}\n")).as_deref(), Some(hash), "{}", v.minor);
            assert_eq!(said(&format!("http {{\nmap_hash_bucket_size 32;\nmap $host $x {{\n{key} 1;\nroot }}\n")).as_deref(), Some("unexpected \"}\" in t:6"), "{}", v.minor);
            let learn = "http {\nupstream b {\nsticky learn create=$upstream_cookie_s lookup=$cookie_s;\nroot }\n";
            let want = if crate::nginx_version::with(Some(v), || nginx_has("sticky")) { "\"sticky\" directive \"zone\" parameter is not specified in t:4" } else { "unknown directive \"sticky\" in t:4" };
            assert_eq!(said(learn).as_deref(), Some(want), "{}", v.minor);
            assert_eq!(said("http {\nupstream b {\nleast_conn;\nroot }\n").as_deref(), Some("unexpected \"}\" in t:5"), "{}", v.minor);
        }
    }

    #[test]
    fn warnings_of_a_closed_block_are_given_only_before_a_later_error() {
        let http = "http {\nvariables_hash_max_size 8;\nserver { listen 8080; server_name a; }\nserver { listen 8080; server_name a; }\n";
        let stream = "stream {\nserver { listen 9000 proxy_protocol; return a; }\nserver { listen 9000 backlog=5; return b; }\n";
        let conflict = "conflicting server name \"a\" on 0.0.0.0:8080, ignored";
        let hash = "could not build optimal variables_hash, you should increase either variables_hash_max_size: 8 or variables_hash_bucket_size: 64; ignoring variables_hash_bucket_size";
        let map = "could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size";
        let redefined = "protocol options redefined for 0.0.0.0:9000 in t:4";
        for v in crate::nginx_version::VERSIONS {
            let redefined: &[&str] = if crate::nginx_version::with(Some(v), || crate::nginx_version::since("1.25")) { &[redefined] } else { &[] };
            for (text, want) in [
                (format!("{http}}}\nnosuch on;\n"), &[conflict, hash][..]),
                (format!("{http}}}\nworker_priority 1 2;\n"), &[conflict, hash]),
                (format!("{http}}}\nworker_priority x;\n"), &[conflict, hash]),
                (format!("{http}}}\n}}\n"), &[conflict, hash]),
                (format!("{http}}}\nuser nobody"), &[conflict, hash]),
                (format!("nosuch on;\n{http}}}\n"), &[]),
                (format!("worker_priority 1 2;\n{http}}}\n"), &[]),
                (format!("{http}nosuch on;\n}}\n"), &[]),
                (format!("{http}root }}\n"), &[]),
                (format!("{stream}root }}\n"), redefined),
                ("http {\nmap_hash_max_size 1;\nmap $uri $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; h 8; }\nserver { listen 8080; }\nnosuch on;\n}\n".into(), &[map]),
                ("http {\nserver { listen 8080; server_name a/b; }\nimage_filter_sharpen 1;\nserver { listen 8080; server_name c/d; }\n}\n}\n".into(), &["server name \"a/b\" has suspicious symbols in t:3"]),
            ] {
                let report = crate::report::tests::checked_at(v.minor, &format!("events {{ }}\n{text}"));
                assert!(report.error.is_some(), "{} {text}", v.minor);
                let mut said: Vec<String> = report.warnings.iter().chain(&report.conflicts).map(|w| w.to_string().replace("/c/t.conf:", "t:")).collect();
                said.sort();
                assert_eq!(said, want, "{} {text}", v.minor);
            }
        }
    }

    #[test]
    fn an_unknown_directive_in_http_comes_before_an_unknown_variable_in_the_same_http() {
        let server = "server { listen 8080; return 200 $nosuch; }";
        for v in crate::nginx_version::VERSIONS {
            for (text, want) in [
                (format!("http {{\n{server}\nnosuch 1;\n}}\n"), "unknown directive \"nosuch\" in t:4"),
                (format!("http {{\nnosuch 1;\n{server}\n}}\n"), "unknown directive \"nosuch\" in t:3"),
                ("http {\nserver { return 200 $nosuch; location / {\nnosuch 1;\n} }\n}\n".into(), "unknown directive \"nosuch\" in t:4"),
                (format!("http {{\n{server}\nnosuch 1;\n}}\nother 1;\n"), "unknown directive \"nosuch\" in t:4"),
                (format!("http {{\n{server}\n}}\nstream {{\nnosuch 1;\n}}\n"), "unknown \"nosuch\" variable"),
                (format!("http {{\n{server}\n}}\n"), "unknown \"nosuch\" variable"),
            ] {
                let error = crate::report::tests::checked_at(v.minor, &format!("events {{ }}\n{text}")).error.map(|e| e.to_string().replace("/c/t.conf:", "t:"));
                assert_eq!(error.as_deref(), Some(want), "{} {text}", v.minor);
            }
        }
    }

    #[test]
    fn a_bad_value_comes_before_a_later_syntax_error() {
        for (line, want) in [
            ("client_max_body_size abc", "\"client_max_body_size\" directive invalid value"),
            ("client_body_buffer_size 1g", "\"client_body_buffer_size\" directive invalid value"),
            ("send_timeout 5x", "\"send_timeout\" directive invalid value"),
            ("keepalive_timeout 5s abc", "\"keepalive_timeout\" directive invalid value"),
            ("keepalive_requests abc", "\"keepalive_requests\" directive invalid number"),
            ("sendfile maybe", "invalid value \"maybe\" in \"sendfile\" directive, it must be \"on\" or \"off\""),
            ("server_tokens maybe", "invalid value \"maybe\""),
            ("if_modified_since later", "invalid value \"later\""),
            ("limit_rate 1g", "\"limit_rate\" directive invalid value"),
            ("limit_rate ${a", "the closing bracket in \"a\" variable is missing"),
            ("limit_rate_after fast", "\"limit_rate_after\" directive invalid value"),
            ("limit_rate 1k; limit_rate fast", "\"limit_rate\" directive is duplicate"),
            ("expires later", "\"expires\" directive invalid value"),
            ("expires later $a", "\"expires\" directive invalid value"),
            ("expires @25h", "\"expires\" directive daily time value must be less than 24 hours"),
            ("aio thread", "\"aio\" directive invalid value"),
            ("aio threads=$", "invalid variable name"),
            ("large_client_header_buffers 0 8k", "\"large_client_header_buffers\" directive invalid value"),
            ("large_client_header_buffers 4 8x", "\"large_client_header_buffers\" directive invalid value"),
            ("large_client_header_buffers 4 0", "\"large_client_header_buffers\" directive invalid value"),
            ("client_header_buffer_size 1g", "\"client_header_buffer_size\" directive invalid value"),
            ("connection_pool_size 64", "the pool size must be no less than 112"),
            ("connection_pool_size 120", "the pool size must be a multiple of 16"),
            ("disable_symlinks yes", "invalid parameter \"yes\""),
            ("disable_symlinks from=/a", "\"disable_symlinks\" must have \"off\", \"on\" or \"if_not_owner\" parameter"),
            ("disable_symlinks on off", "duplicate parameters \"on off\""),
            ("disable_symlinks off from=/a", "\"from=\" cannot be used with \"off\" parameter"),
            ("keepalive_disable msie6 opera", "invalid value \"opera\""),
            ("autoindex_format yaml", "invalid value \"yaml\""),
        ] {
            for tail in ["}\n", "error_log \"a;\n"] {
                let text = format!("http {{\n server {{\n  listen 80;\n  {line};\n }}\n}}\n{tail}");
                assert_eq!(reported(&text, ""), format!("{want} in t:4"), "{text}");
            }
        }
        for line in ["client_max_body_size 10M", "send_timeout 1m30s", "keepalive_timeout 5s 5", "sendfile ON", "server_tokens build", "if_modified_since exact",
            "limit_rate $arg_a", "limit_rate_after 1m", "expires modified $arg_a", "expires -1", "aio threads=nosuch", "aio threads=$arg_a", "aio on",
            "large_client_header_buffers 4 8k", "client_header_buffer_size 1k", "connection_pool_size 256", "disable_symlinks on from=$arg_a",
            "keepalive_disable none; keepalive_disable msie6", "autoindex_format JSON"] {
            let text = format!("http {{\n server {{\n  {line};\n }}\n}}\n}}\n");
            assert_eq!(reported(&text, ""), "unexpected \"}\" in t:6", "{text}");
        }
    }

    #[test]
    fn a_duplicate_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("http {\n server {\n  root /a;\n  root /b;\n }\n}\n}\n", "\"root\" directive is duplicate in t:4"),
            ("http {\n server {\n  location / {\n   alias /a/;\n   root /b;\n  }\n }\n}\nerror_log \"a;\n", "\"root\" directive is duplicate, \"alias\" directive was specified earlier in t:5"),
            ("http {\n root /a;\n server {\n  root /b;\n  location / { alias /c/; alias /d/; }\n }\n", "\"alias\" directive is duplicate in t:5"),
            ("http {\n server {\n  listen 80 default_server;\n }\n server {\n  listen *:80 default;\n }\n}\n}\n", "a duplicate default server for 0.0.0.0:80 in t:6"),
            ("http {\n server { listen 127.0.0.1:8080 default_server ssl; }\n server { listen 127.0.0.1:8080 http2 default_server; }\n", "a duplicate default server for 127.0.0.1:8080 in t:3"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    #[test]
    fn a_missing_certificate_at_the_end_of_http_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("http {\n server {\n  listen 443 ssl;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:2"),
            ("http {\n server {\n  listen 80;\n }\n server {\n  listen 127.0.0.1:443 ssl;\n }\n}\nerror_log \"a;\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:5"),
            ("http {\n server {\n  listen 443;\n }\n server {\n  listen *:443 ssl http2;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:2"),
            ("http {\n server {\n  listen 127.0.0.1:443 ssl;\n }\n server {\n  listen 81;\n  listen 443 ssl;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:2"),
            ("http {\n server {\n  listen 81;\n  listen 444 ssl;\n }\n server {\n  listen 443 ssl;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:2"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
        for (text, want) in [
            ("http {\n server {\n  listen 443 ssl;\n", "unexpected end of file, expecting \"}\" in t:4"),
            ("http {\n server {\n  listen 443 ssl;\n  ssl_certificate a;\n }\n}\n}\n", "no \"ssl_certificate_key\" is defined for certificate \"a\""),
            ("http {\n ssl_certificate a;\n server {\n  listen 443 ssl;\n }\n}\n}\n", "no \"ssl_certificate_key\" is defined for certificate \"a\""),
            ("http {\n server {\n  listen 443 ssl default_server;\n }\n}\n}\n", "unexpected \"}\" in t:6"),
            ("http {\n server {\n  listen localhost:443 ssl;\n }\n}\n}\n", "unexpected \"}\" in t:6"),
            ("http {\n server {\n  server_name a;\n }\n server {\n  listen 443 ssl;\n }\n}\n}\n", "unexpected \"}\" in t:9"),
            ("http {\n server {\n  listen 443;\n }\n}\n}\n", "unexpected \"}\" in t:6"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    #[test]
    fn an_error_at_the_end_of_stream_comes_before_a_later_syntax_error() {
        use crate::nginx_version::{NginxVersion, with};
        let missing = |line: usize| format!("no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:{line}");
        let unhandled = |line: usize| format!("no handler for server in t:{line}");
        let brace = |line: usize| format!("unexpected \"}}\" in t:{line}");
        for (text, want) in [
            ("stream {\n server {\n  listen 443 ssl;\n  return a;\n }\n}\n}\n", [missing(3), missing(2), missing(2)]),
            ("stream {\n server {\n  listen 80;\n  return a;\n }\n server {\n  listen 443 ssl;\n  listen 444 ssl;\n  proxy_pass 127.0.0.1:1;\n }\n}\n}\n", [missing(8), missing(6), missing(6)]),
            ("stream {\n server {\n  listen 443 ssl;\n  return a;\n }\n server {\n  listen 80;\n }\n}\n}\n", [unhandled(6), unhandled(6), missing(2)]),
            ("stream {\n server {\n  listen 443 ssl;\n  ssl_certificate a;\n  return a;\n }\n}\n}\n", [brace(8), brace(8), brace(8)]),
            ("stream {\n server {\n  listen localhost:443 ssl;\n  return a;\n }\n}\n}\n", [brace(7), brace(7), brace(7)]),
            ("stream {\n server {\n  listen 443;\n  return a;\n }\n}\n}\n", [brace(7), brace(7), brace(7)]),
        ] {
            for (minor, want) in ["1.24", "1.26", "1.31"].into_iter().zip(want) {
                assert_eq!(with(Some(NginxVersion::find(minor).unwrap()), || reported(text, "")), want, "{minor} {text}");
            }
        }
        assert_eq!(reported("stream {\n server {\n  listen 443 ssl;\n  return a;\n }\n", ""), "unexpected end of file, expecting \"}\" in t:6");
    }

    #[test]
    fn an_error_at_the_end_of_mail_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("mail {\n auth_http 127.0.0.1:1;\n server {\n  listen 993 ssl;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:4"),
            ("mail {\n server {\n  listen 143;\n }\n server {\n  starttls on;\n  listen 993 ssl;\n }\n}\nerror_log \"a;\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:7"),
            ("mail {\n starttls only;\n server {\n  listen 143;\n  starttls off;\n }\n server {\n  listen 110;\n }\n}\n}\n", "no \"ssl_certificate\" is defined for the \"starttls\" directive in t:2"),
            ("mail {\n server {\n  listen 993 ssl;\n }\n server {\n  listen 9000;\n }\n}\n}\n", "unknown mail protocol for server in t:5"),
            ("mail {\n server {\n  listen 143;\n  auth_http 127.0.0.1:1;\n }\n server {\n  listen 9000;\n  protocol imap;\n }\n}\n}\n", "no \"auth_http\" is defined for server in t:6"),
            ("mail {\n auth_http 127.0.0.1:1;\n server {\n  listen 993 ssl;\n  ssl_certificate a;\n }\n}\n}\n", "unexpected \"}\" in t:8"),
            ("mail {\n auth_http 127.0.0.1:1;\n server {\n  listen 143;\n }\n}\n}\n", "unexpected \"}\" in t:7"),
            ("mail {\n server {\n  listen 993 ssl;\n }\n", "unexpected end of file, expecting \"}\" in t:5"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    fn warned(minor: &str, text: &str) -> (Vec<String>, String) {
        use crate::nginx_version::{NginxVersion, with};
        with(Some(NginxVersion::find(minor).unwrap()), || {
            let (parsed, error) = read_up_to_error(text, Path::new("t"), Path::new("/c"), &Included(""));
            let mut warnings = Vec::new();
            let first = refusal_noting(&parsed.directives, Context::Main, None, &mut warnings).or(error).unwrap();
            (warnings, first)
        })
    }

    #[test]
    fn warnings_before_a_syntax_error_are_kept_in_order() {
        let http2 = |line: usize| format!("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in t:{line}");
        let ssl = |line: usize| format!("the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead in t:{line}");
        let lowat = |line: usize| format!("\"send_lowat\" is not supported, ignored in t:{line}");
        let text = "http {\n send_lowat 1k;\n server {\n  listen 80 http2;\n  server_name a/b c d/e;\n  ;\n  send_lowat 1k;\n }\n}\n";
        let names = ["a/b", "d/e"].map(|n| format!("server name \"{n}\" has suspicious symbols in t:5"));
        let error = "unexpected \";\" in t:6".to_string();
        assert_eq!(warned("1.31", text), ([vec![lowat(2), http2(4)], names.to_vec()].concat(), error.clone()));
        assert_eq!(warned("1.24", text), ([vec![lowat(2)], names.to_vec()].concat(), error));
        let text = "http {\n send_lowat 1k;\n ssl off;\n send_lowat 1k;\n}\n}\n";
        assert_eq!(warned("1.24", text), (vec![lowat(2), ssl(3), lowat(4)], "unexpected \"}\" in t:6".into()));
        assert_eq!(warned("1.25", text), (vec![lowat(2)], "unknown directive \"ssl\" in t:3".into()));
    }

    #[test]
    fn a_refused_listen_warns_only_of_the_parameters_before_the_refused_one() {
        let http2 = "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in t:2".to_string();
        for (args, warnings) in [("80 http2 nosuch", vec![http2]), ("80 nosuch http2", Vec::new()), ("80:x http2", Vec::new())] {
            let (said, error) = warned("1.31", &format!("http {{ server {{\nlisten {args};\nlisten 81 http2;\n}} }}\n}}\n"));
            assert_eq!(said, warnings, "{args}");
            assert!(error.ends_with(" in t:2"), "{error}");
        }
    }

    #[test]
    fn each_kind_of_warning_is_read_before_a_syntax_error() {
        for (minor, text, want) in [
            ("1.31", "http {\nhttp2_idle_timeout 1m;\nhttp2_push off;\n;", vec!["the \"http2_idle_timeout\" directive is obsolete, use the \"keepalive_timeout\" directive instead in t:2", "the \"http2_push\" directive is obsolete, ignored in t:3"]),
            ("1.24", "http {\nhttp2_push off;\n;", vec![]),
            ("1.31", "http {\nindex /a /b c;\nallow 10.0.0.1/8;\ngzip_types text/html;\n;", vec!["only the last index in \"index\" directive should be absolute in t:2", "only the last index in \"index\" directive should be absolute in t:2", "low address bits of 10.0.0.1/8 are meaningless in t:3", "duplicate MIME type \"text/html\" in t:4"]),
            ("1.31", "http {\nproxy_next_upstream error;\nproxy_next_upstream error;\n;", vec!["duplicate value \"error\" in t:3"]),
            ("1.31", "http {\nssl_protocols TLSv1.2 TLSv1.2;\n;", vec!["duplicate value \"TLSv1.2\" in t:2"]),
            ("1.31", "http {\nupstream a {\nip_hash;\nleast_conn;\nrandom;\n;", vec!["load balancing method redefined in t:4", "load balancing method redefined in t:5"]),
            ("1.31", "stream {\nproxy_upstream_buffer 1k;\n;", vec!["the \"proxy_upstream_buffer\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in t:2"]),
            ("1.24", "mail {\nssl on;\n;", vec!["the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead in t:2"]),
        ] {
            let (said, error) = warned(minor, text);
            assert_eq!(said, want, "{text}");
            assert!(error.starts_with("unexpected \";\""), "{error}");
        }
    }

    #[test]
    fn a_duplicate_location_at_the_end_of_http_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("http {\n server {\n  listen 80;\n  location /a { }\n  location /a { }\n }\n}\n}\n", "duplicate location \"/a\" in t:5"),
            ("http {\n server {\n  location /a { }\n  location /a { }\n }\n server {\n  connection_pool_size 16k;\n }\n}\n}\n", "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t:9"),
            ("http {\n server {\n  location /a { }\n  location /a { proxy_buffers 1 4k; }\n }\n}\n}\n", "there must be at least 2 \"proxy_buffers\" in t:6"),
            ("http {\n server {\n  listen 80;\n  location /a { }\n  location /a { }\n }\n}\nerror_log \"a;\n", "duplicate location \"/a\" in t:5"),
            ("http {\n server {\n  listen 80;\n  location /b { }\n  location /b { }\n  location /a { }\n  location ^~ /a { }\n }\n}\n}\n", "duplicate location \"/a\" in t:7"),
            ("http {\n server {\n  listen 80;\n  location /a-b { }\n  location /a-b { }\n  location /a/b { }\n  location /a/b { }\n }\n}\n}\n", "duplicate location \"/a/b\" in t:7"),
            ("http {\n server {\n  listen 80;\n  location /a { }\n  location /a { }\n  location /b {\n   location /b/c { }\n   location /b/c { }\n  }\n }\n}\n}\n", "duplicate location \"/b/c\" in t:8"),
            ("http {\n server {\n  listen 80;\n  location =/a { }\n  location = /a { }\n }\n}\n}\n", "duplicate location \"/a\" in t:5"),
            ("http {\n server {\n  listen 80;\n  location = /a { }\n  location /a { }\n  location /a { }\n }\n}\n}\n", "duplicate location \"/a\" in t:6"),
            ("http {\n server {\n  listen 80;\n  listen 443 ssl;\n  location /a { }\n  location /a { }\n }\n}\n}\n", "duplicate location \"/a\" in t:6"),
            ("http {\n server {\n  listen 80;\n  location /a { }\n  location = /a { }\n }\n}\n}\n", "unexpected \"}\" in t:8"),
            ("http {\n server {\n  listen 80;\n  location @a { }\n  location @a { }\n }\n}\n}\n", "unexpected \"}\" in t:8"),
            ("http {\n server {\n  listen 80;\n  location ~ a { }\n  location ~ a { }\n }\n}\n}\n", "unexpected \"}\" in t:8"),
            ("http {\n server {\n  listen 80;\n  location ~ /a {\n   location /a { }\n   location /a { }\n  }\n }\n}\n}\n", "unexpected \"}\" in t:10"),
            ("http {\n server {\n  location /a { }\n  location /a { }\n", "unexpected end of file, expecting \"}\" in t:5"),
            ("http {\n server {\n  location /a { }\n }\n server {\n  location /a { }\n }\n}\n}\n", "unexpected \"}\" in t:9"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    #[test]
    fn an_error_at_the_end_of_a_block_on_one_line_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("http { server { listen 80; location /a { } location /a { } } }\n}\n", "duplicate location \"/a\" in t:1"),
            ("http { server { listen 80; location /a { } location /a { } } } }\n", "duplicate location \"/a\" in t:1"),
            ("http { server { listen 443 ssl; } }\n}\n", "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t:1"),
            ("http { server { connection_pool_size 16k; } }\n}\n", "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\" in t:1"),
            ("mail { server { listen 25; protocol smtp; } }\n}\n", "no \"auth_http\" is defined for server in t:1"),
            ("http { server { listen 80; location /a { } location /a { } }", "unexpected end of file, expecting \"}\" in t:1"),
            ("http { server { listen 443 ssl; }\n", "unexpected end of file, expecting \"}\" in t:2"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    #[test]
    fn a_syntax_error_stays_after_what_nginx_does_not_refuse_while_reading() {
        for (text, want) in [
            ("http {\n server {\n  root /a;\n  location / { root /b; }\n }\n}\n}\n", "unexpected \"}\" in t:7"),
            ("http {\n server {\n  server_name a;\n  server_name a;\n }\n server {\n  server_name a;\n }\n}\n}\n", "unexpected \"}\" in t:10"),
            ("http {\n server { listen 80 default_server; }\n server { listen 81 default_server; }\n server { listen 127.0.0.1:80 default_server; }\n}\n}\n", "unexpected \"}\" in t:6"),
            ("http {\n server { listen 80 default_server; }\n server { listen localhost:80 default_server; }\n}\n}\n", "unexpected \"}\" in t:5"),
            ("stream {\n server { listen 80 default_server; }\n server { listen 80 default_server; }\n}\n}\n", "unexpected \"}\" in t:5"),
        ] {
            assert_eq!(reported(text, ""), want, "{text}");
        }
    }

    #[test]
    fn an_error_at_a_directive_in_an_open_block_comes_before_a_later_syntax_error() {
        use crate::nginx_version::{VERSIONS, with};
        let format = "unknown log format \"nosuch\" in /c/t.conf:4";
        let brace = |line: usize| format!("unexpected \"}}\" in /c/t.conf:{line}");
        let quote = "unexpected end of file, expecting \";\" or \"}\" in /c/t.conf:6";
        let eof = |line: usize| format!("unexpected end of file, expecting \"}}\" in /c/t.conf:{line}");
        let server = |inside: &str| format!("events {{ }}\nhttp {{\nserver {{ listen 80;\n{inside}\n");
        let cases = [
            (server("access_log /a.log nosuch;\nroot }"), format.to_string()),
            (server("access_log /a.log nosuch;\nroot /a\n}"), format.to_string()),
            (server("access_log /a.log nosuch;\nroot \"/a;"), format.to_string()),
            (server("access_log /a.log nosuch;"), format.to_string()),
            (server("access_log /a.log nosuch;\nnosuch 1;\nroot }"), format.to_string()),
            (server("nosuch 1;\naccess_log /a.log nosuch;\nroot }"), "unknown directive \"nosuch\" in /c/t.conf:4".into()),
            (server("access_log /a.log combined;\nroot \"/a;"), quote.into()),
            (server("location /a { }\nlocation /a { }\nroot }"), brace(6)),
            (server("listen 443 ssl;\nroot }"), brace(5)),
            (server("listen 443 ssl; }\nserver { root }"), brace(5)),
            (server("ssl_certificate a;\nroot }"), brace(5)),
            (server("return 200 $nosuch;\nroot }"), brace(5)),
            (server("connection_pool_size 16k;\nroot }"), brace(5)),
            (server("location / { fastcgi_pass 127.0.0.1; }\nroot }"), brace(5)),
            ("events { }\nhttp {\nupstream u {\n".into(), eof(4)),
            ("events { }\nstream {\nserver {\n".into(), eof(4)),
            ("events { }\nstream {\nserver { listen 80; }\n".into(), eof(4)),
            ("events { }\nmail {\nserver { listen 9000; }\n".into(), eof(4)),
        ];
        for v in VERSIONS {
            for (text, want) in &cases {
                let error = with(Some(v), || crate::report::tests::checked_uploaded(text, Vec::new())).error.unwrap();
                let (file, line) = error.at.unwrap();
                assert_eq!(&format!("{} in {file}:{line}", error.message), want, "{} {text}", v.minor);
            }
        }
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
