//! The analysis module: the free functions that find what nginx accepts but does differently from what the configuration seems to say.

use super::*;

/// Finds each server name that an earlier server has on the same address, as nginx does when it
/// builds the server names of an address: a server without `server_name` has the name "", a name
/// such as ".example.com" also takes "example.com", and regular expressions never conflict. A QUIC
/// address is apart from the TCP one on the same port.
pub(super) fn conflicting_names(block: &[Directive], servers: &[Server]) -> Vec<(String, String)> {
    let blocks: Vec<&Directive> = block.iter().filter(|d| d.name == "server").collect();
    let names: Vec<Vec<String>> = blocks.iter().map(|d| {
        let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
        if given.is_empty() { return vec![String::new()] }
        given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_lowercase()).collect()
    }).collect();
    let keys = |n: &str| -> Vec<(u8, String)> {
        if let Some(rest) = n.strip_prefix('.') { vec![(0, rest.to_string()), (1, n.to_string())] }
        else if let Some(rest) = n.strip_prefix('*') { vec![(1, rest.to_string())] }
        else if n.ends_with(".*") { vec![(2, n.to_string())] }
        else { vec![(0, n.to_string())] }
    };
    let mut sockets: Vec<(SocketAddr, bool)> = Vec::new();
    for a in servers.iter().flat_map(|s| &s.sockets) { if !sockets.contains(a) { sockets.push(*a) } }
    let mut conflicts = Vec::new();
    for socket in sockets {
        let (addr, mut taken) = (socket.0, HashMap::<(u8, String), usize>::new());
        for (i, _) in servers.iter().enumerate().filter(|(_, s)| s.sockets.contains(&socket)) {
            for n in &names[i] {
                let keys = keys(n);
                if keys.iter().any(|k| taken.get(k).is_some_and(|&j| j != i)) {
                    conflicts.push((blocks[i].at.clone(), format!("conflicting server name \"{n}\" on {addr}, ignored")));
                    continue;
                }
                keys.into_iter().for_each(|k| { taken.entry(k).or_insert(i); });
            }
        }
    }
    conflicts
}

/// The array directives that a level takes from the one around it only when it has none of its
/// own, as nginx merges them: one at an inner level drops all those of the outer levels.
const ARRAYS: [&str; 7] = ["add_header", "add_trailer", "proxy_set_header", "grpc_set_header", "fastcgi_param", "scgi_param", "uwsgi_param"];

/// Finds each entry of an array directive that an inner level (server, location, `if` in
/// location) drops by having entries of its own, unless the inner level repeats its name.
/// `add_header_inherit merge` (and `add_trailer_inherit`) keeps them; `off` drops them on purpose.
pub(super) fn dropped_arrays(block: &[Directive]) -> Vec<(String, String)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mode { On, Off, Merge }
    fn walk(kind: &str, block: &[Directive], around: &[(String, &Directive)], mode: Mode, out: &mut Vec<(String, String)>) {
        let key = |d: &Directive| if kind.ends_with("_param") { d.args[0].clone() } else { d.args[0].to_lowercase() };
        let inherit = format!("{kind}_inherit");
        let mode = match block.iter().rev().find(|d| d.name == inherit).map(|d| d.args[0].as_str()) {
            Some("off") => Mode::Off,
            Some("merge") => Mode::Merge,
            Some("on") => Mode::On,
            _ => mode,
        };
        let own: Vec<(String, &Directive)> = block.iter().filter(|d| d.name == kind && !d.args.is_empty()).map(|d| (key(d), d)).collect();
        let here: Vec<(String, &Directive)> = match (mode, own.is_empty()) {
            (Mode::Merge, _) => around.iter().cloned().chain(own).collect(),
            (Mode::On, true) => around.to_vec(),
            (Mode::On, false) => {
                for (_, d) in around.iter().filter(|(k, _)| !own.iter().any(|(o, _)| o == k)) {
                    out.push((own[0].1.at.clone(), format!("\"{kind} {}\" of {} is dropped by the \"{kind}\"", d.args[0], d.at)));
                }
                own
            }
            (Mode::Off, _) => own,
        };
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location" | "if")) {
            walk(kind, d.block.as_deref().unwrap_or_default(), &here, mode, out);
        }
    }
    let mut out = Vec::new();
    for kind in ARRAYS { walk(kind, block, &[], Mode::On, &mut out) }
    out
}

/// The regexes that always match a URI, as each one starts with "/".
const CATCH_ALL: [&str; 13] = ["", ".", "/", "^", "^/", ".*", "^.*", ".*$", "^.*$", "(.*)", "^(.*)$", "^/.*", "^/(.*)"];

/// Finds where nginx's order of picking a location surprises: a regex location that answers a
/// URI under a prefix location without `^~` (the first regex that matches wins over the longest
/// prefix), and a regex location that an earlier one always answers before it. Only the locations
/// at a server's own level are compared, and a prefix with nested locations or `location /` is
/// left out. Each warning on a prefix names a URI checked against the real regexes.
pub(super) fn location_order(block: &[Directive]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for server in block.iter().filter(|d| d.name == "server") {
        let locations: Vec<(&Directive, Match, String)> = server.block.iter().flatten().filter(|d| d.name == "location")
            .filter_map(|d| location(&d.args).ok().map(|(kind, path)| (d, kind, path))).collect();
        let regexes: Vec<(&Directive, &regex::bytes::Regex, &String)> = locations.iter()
            .filter_map(|(d, kind, path)| if let Match::Regex(re) = kind { Some((*d, re, path)) } else { None }).collect();
        let name = |d: &Directive| d.args.join(" ");
        for (i, (b, _, path)) in regexes.iter().enumerate() {
            let caseless = b.args[0] == "~*";
            let earlier = regexes[..i].iter().find(|(a, _, p)| CATCH_ALL.contains(&p.as_str()) || *p == *path && (a.args[0] == "~*" || !caseless));
            if let Some((a, _, p)) = earlier {
                let what = if CATCH_ALL.contains(&p.as_str()) { "every URI" } else { "every URI it matches" };
                out.push((b.at.clone(), format!("location \"{}\" is never used: location \"{}\" of {} before it matches {what}", name(b), name(a), a.at)));
            }
        }
        for (d, kind, path) in &locations {
            if !matches!(kind, Match::Prefix) || path == "/" || d.block.iter().flatten().any(|d| d.name == "location") { continue }
            let longest = |uri: &str| locations.iter().filter(|(_, k, p)| matches!(k, Match::Prefix | Match::NoRegex) && uri.starts_with(p.as_str())).map(|(_, _, p)| p.len()).max();
            let exact = |uri: &str| locations.iter().any(|(_, k, p)| matches!(k, Match::Exact) && p == uri);
            let found = regexes.iter().find_map(|(_, _, p)| {
                let s = regex_sample(p);
                [format!("{path}a{s}"), format!("{path}{s}"), s.clone(), path.clone()].into_iter().find(|u| {
                    u.starts_with(path.as_str()) && !u.contains("//") && u.bytes().all(|c| c.is_ascii_graphic() && !b"?#%".contains(&c))
                        && longest(u) == Some(path.len()) && !exact(u) && regexes.iter().any(|(_, re, _)| re.is_match(u.as_bytes()))
                })
            });
            if let Some(uri) = found {
                let (r, _, _) = regexes.iter().find(|(_, re, _)| re.is_match(uri.as_bytes())).unwrap();
                out.push((d.at.clone(), format!("location \"{}\" of {} answers \"{uri}\" instead of location \"{path}\": nginx tries the regexes before a prefix without \"^~\"", name(r), r.at)));
            }
        }
    }
    out
}

/// A string that a regex is likely to match, taking the first branch of each alternation and
/// each repeated item once. It is a guess: the caller checks it against the regex.
pub(super) fn regex_sample(p: &str) -> String {
    let (mut out, mut chars, mut skip, mut depth) = (String::new(), p.chars().peekable(), 0usize, 0usize);
    while let Some(c) = chars.next() {
        if skip > 0 {
            match c {
                '\\' => { chars.next(); }
                '(' => skip += 1,
                ')' => { skip -= 1; if skip == 0 { depth -= 1 } }
                _ => {}
            }
            continue;
        }
        match c {
            '^' | '$' | '*' | '+' | '?' => {}
            '{' => { for c in chars.by_ref() { if c == '}' { break } } }
            '(' => {
                depth += 1;
                if chars.peek() == Some(&'?') {
                    chars.next();
                    if let Some('<' | 'P' | '\'') = chars.next() { for c in chars.by_ref() { if c == '>' || c == '\'' { break } } }
                }
            }
            ')' => depth = depth.saturating_sub(1),
            '|' if depth > 0 => skip = 1,
            '|' => break,
            '.' => out.push('a'),
            '[' => {
                let mut first = None;
                if chars.peek() == Some(&'^') { chars.next(); first = Some('a') }
                let mut start = true;
                while let Some(c) = chars.next() {
                    if c == ']' && !start { break }
                    start = false;
                    let c = if c == '\\' { chars.next().unwrap_or('a') } else { c };
                    first.get_or_insert(c);
                }
                out.push(first.unwrap_or('a'));
            }
            '\\' => match chars.next() {
                Some('d') => out.push('0'),
                Some('w') => out.push('a'),
                Some('s' | 'b' | 'B' | 'A' | 'z' | 'Z') | None => {}
                Some(c) => out.push(c),
            },
            c => out.push(c),
        }
    }
    out
}

/// Finds each `if` in a location with `try_files` that can let the request go on in the `if`'s
/// own configuration: nginx's try_files module has no merge, so when the `if` matches, the
/// request is served without the location's `try_files`. An `if` with a `return`, or a `rewrite`
/// that ends with `last`, `redirect` or `permanent` or redirects to a URL, is left alone.
pub(super) fn skipped_try_files(block: &[Directive]) -> Vec<(String, String)> {
    fn leaves(d: &Directive) -> bool {
        d.name == "return" || d.name == "rewrite" && d.args.len() >= 2
            && (matches!(d.args.last().map(String::as_str), Some("last" | "redirect" | "permanent"))
                || ["http://", "https://", "$scheme"].iter().any(|p| d.args[1].starts_with(p)))
    }
    fn walk(block: &[Directive], out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location")) {
            let inner = d.block.as_deref().unwrap_or_default();
            let try_files = inner.iter().find(|d| d.name == "try_files").filter(|_| d.name == "location");
            if let Some(t) = try_files {
                for i in inner.iter().filter(|d| d.name == "if" && !d.block.iter().flatten().any(leaves)) {
                    out.push((i.at.clone(), format!("\"try_files\" of {} is not run when the \"if\" matches", t.at)));
                }
            }
            walk(inner, out);
        }
    }
    let mut out = Vec::new();
    walk(block, &mut out);
    out
}
