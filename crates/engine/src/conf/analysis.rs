use super::*;
use regex_syntax::hir::{Class, Hir, HirKind};
use std::cell::Cell;

pub fn by_address<'a, T: std::hash::Hash + Eq + 'a>(lists: impl Iterator<Item = &'a [T]>) -> Vec<(&'a T, Vec<usize>)> {
    let (mut places, mut out) = (HashMap::<&T, usize>::new(), Vec::<(&T, Vec<usize>)>::new());
    for (i, list) in lists.enumerate() {
        for address in list {
            let place = *places.entry(address).or_insert_with(|| { out.push((address, Vec::new())); out.len() - 1 });
            if out[place].1.last() != Some(&i) { out[place].1.push(i) }
        }
    }
    out
}

pub fn open_files(connections: u64, rlimit_nofile: Option<u64>, limit: u64) -> Option<String> {
    (connections > limit && rlimit_nofile.is_none_or(|n| connections > n))
        .then(|| format!("{connections} worker_connections exceed open file resource limit: {}", rlimit_nofile.unwrap_or(limit)))
}

pub fn conflicting_names(host: &dyn Host, block: &[Directive], sockets: &[Vec<(Socket, bool)>]) -> Result<Vec<(String, String)>, String> {
    let blocks: Vec<&Directive> = block.iter().filter(|d| d.name == "server").collect();
    let names: Vec<Vec<String>> = blocks.iter().map(|d| {
        let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
        if given.is_empty() { return vec![String::new()] }
        given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| crate::server_name::host_named(host, n).to_lowercase()).collect()
    }).collect();
    let captures: Vec<bool> = blocks.iter().map(|d| d.block.iter().flatten().filter(|d| d.name == "server_name").flat_map(|d| &d.args).filter(|n| n.starts_with('~'))
        .any(|n| crate::server_name::server_name(n).is_ok_and(|found| found.iter().any(|f| matches!(f, crate::server_name::ServerName::Regex(re) if re.groups() > 1))))).collect();
    let keys = |n: &str| -> Vec<(u8, String)> {
        if let Some(rest) = n.strip_prefix('.') { vec![(0, rest.to_string()), (1, n.to_string())] }
        else if let Some(rest) = n.strip_prefix('*') { vec![(1, rest.to_string())] }
        else if n.ends_with(".*") { vec![(2, n.to_string())] }
        else { vec![(0, n.to_string())] }
    };
    let written = |d: &Directive, addr: &Socket| {
        let names = |l: &&Directive| l.name == "listen" && crate::listen::stood_in(&l.args[0], addr).is_some();
        d.block.iter().flatten().find(names).map_or_else(|| addr.to_string(), |l| shown(host, &l.args[0], addr))
    };
    let mut conflicts = Vec::new();
    for (socket, on) in by_address(sockets.iter().map(|s| &s[..])) {
        let (addr, mut taken) = (&socket.0, HashMap::<(u8, String), usize>::new());
        if on.len() < 2 && !on.iter().any(|&i| captures[i]) { continue }
        for i in on {
            for n in &names[i] {
                if crate::server_name::hash_declined(n) { return Err(format!("invalid server name or wildcard \"{n}\" on {}", written(blocks[i], addr))) }
                let keys = keys(n);
                if keys.iter().any(|k| taken.get(k).is_some_and(|&j| j != i)) {
                    conflicts.push((String::new(), format!("conflicting server name \"{n}\" on {}, ignored", written(blocks[i], addr))));
                }
                for k in keys {
                    if taken.contains_key(&k) { break }
                    taken.insert(k, i);
                }
            }
        }
    }
    Ok(conflicts)
}

pub fn missing_cache_keys(block: &[Directive], end: &str) -> Vec<String> {
    fn walk(kind: &str, block: &[Directive], cache: bool, key: bool, merged: bool, count: &mut usize) {
        let named = |suffix: &str| format!("{kind}_{suffix}");
        let (cache_name, key_name, store_name) = (named("cache"), named("cache_key"), named("store"));
        let stored = merged && block.iter().any(|d| d.name == store_name && d.args.first().is_some_and(|a| a != "off"));
        let cache = !stored && block.iter().find(|d| d.name == cache_name).map_or(cache, |d| d.args.first().is_some_and(|a| a != "off"));
        let key = key || block.iter().any(|d| d.name == key_name);
        if merged && cache && !key { *count += 1 }
        let inner: &[&str] = if merged { &["location", "if", "limit_except"] } else { &["server"] };
        for d in block.iter().filter(|d| inner.contains(&d.name.as_str())) {
            walk(kind, d.block.as_deref().unwrap_or_default(), cache, key, true, count);
        }
    }
    let mut out = Vec::new();
    for kind in ["fastcgi", "uwsgi", "scgi"] {
        let mut count = 0;
        walk(kind, block, false, false, false, &mut count);
        out.extend(std::iter::repeat_n(format!("no \"{kind}_cache_key\" for \"{kind}_cache\" in {end}"), count));
    }
    out
}

const ARRAYS: [&str; 7] = ["add_header", "add_trailer", "proxy_set_header", "grpc_set_header", "fastcgi_param", "scgi_param", "uwsgi_param"];

pub fn dropped_arrays(block: &[Directive]) -> Vec<(String, String)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mode { On, Off, Merge }
    fn walk(kind: &str, block: &[Directive], around: &[(String, &Directive)], mode: Mode, out: &mut Vec<(String, String)>) {
        let key = |d: &Directive| if kind.ends_with("_param") { d.args[0].clone() } else { d.args[0].to_lowercase() };
        let inherit = format!("{kind}_inherit");
        let mode = block.iter().rev().find(|d| d.name == inherit).and_then(|d| crate::units::word(&d.args[0], &[("on", Mode::On), ("off", Mode::Off), ("merge", Mode::Merge)]).ok()).unwrap_or(mode);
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

const CATCH_ALL: [&str; 13] = ["", ".", "/", "^", "^/", ".*", "^.*", ".*$", "^.*$", "(.*)", "^(.*)$", "^/.*", "^/(.*)"];

fn needed_literals(hir: &Hir) -> Vec<String> {
    let folded = |hir: &Hir| -> Option<String> {
        let bytes = match hir.kind() {
            HirKind::Literal(l) => l.0.to_vec(),
            HirKind::Class(Class::Bytes(c)) => {
                let first = c.ranges().first()?.start();
                if !c.ranges().iter().all(|r| r.start() == r.end() && r.start().eq_ignore_ascii_case(&first)) { return None }
                vec![first]
            }
            _ => return None,
        };
        Some(String::from_utf8_lossy(&bytes).to_ascii_lowercase())
    };
    match hir.kind() {
        HirKind::Capture(c) => needed_literals(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => needed_literals(&r.sub),
        HirKind::Alternation(list) => {
            let each: Vec<Vec<String>> = list.iter().map(needed_literals).collect();
            if each.iter().any(Vec::is_empty) { Vec::new() } else { each.concat() }
        }
        HirKind::Concat(list) => {
            let (mut found, mut run) = (Vec::new(), String::new());
            for part in list {
                if let Some(l) = folded(part) { run += &l; continue }
                if !run.is_empty() { found.push(vec![std::mem::take(&mut run)]) }
                found.push(needed_literals(part));
            }
            if !run.is_empty() { found.push(vec![run]) }
            found.into_iter().max_by_key(|l| l.iter().map(String::len).min().unwrap_or(0)).unwrap_or_default()
        }
        _ => folded(hir).into_iter().collect(),
    }
}

struct Regexes<'a> {
    list: Vec<&'a BytesRegex>,
    needed: Vec<Vec<String>>,
    matches: &'a Cell<usize>,
}

struct Part {
    inside: Vec<u64>,
    edge: Vec<u64>,
}

impl<'a> Regexes<'a> {
    fn new(list: Vec<&'a BytesRegex>, matches: &'a Cell<usize>) -> Self {
        let needed = list.iter().map(|re| match re {
            BytesRegex::Plain(re, _) => regex_syntax::ParserBuilder::new().utf8(false).build().parse(re.as_str()).map_or_else(|_| Vec::new(), |hir| needed_literals(&hir)),
            BytesRegex::Back(_) => Vec::new(),
        }).collect();
        Regexes { list, needed, matches }
    }

    fn part(&self, text: &str, touches: impl Fn(&[u8], &[u8], usize) -> bool) -> Part {
        let text = text.to_ascii_lowercase();
        let mut part = Part { inside: vec![0; self.list.len().div_ceil(64)], edge: vec![0; self.list.len().div_ceil(64)] };
        for (i, needed) in self.needed.iter().enumerate() {
            let bit = 1 << (i % 64);
            if needed.is_empty() || needed.iter().any(|l| text.contains(l.as_str())) { part.inside[i / 64] |= bit }
            else if needed.iter().any(|l| (1..l.len()).any(|k| touches(text.as_bytes(), l.as_bytes(), k))) { part.edge[i / 64] |= bit }
        }
        part
    }

    fn start(&self, text: &str) -> Part {
        self.part(text, |text, literal, k| text.ends_with(&literal[..k]))
    }

    fn end(&self, text: &str) -> Part {
        self.part(text, |text, literal, k| text.starts_with(&literal[k..]))
    }

    fn first(&self, uri: &str, possible: &[u64]) -> Option<usize> {
        possible.iter().enumerate().flat_map(|(w, bits)| (0..64).filter(move |b| bits >> b & 1 == 1).map(move |b| w * 64 + b)).find(|&i| {
            self.matches.set(self.matches.get() + 1);
            self.list[i].is_match(uri.as_bytes(), &Default::default()) == Ok(true)
        })
    }
}

fn joined(start: &Part, end: &Part) -> Vec<u64> {
    (0..start.inside.len()).map(|w| start.inside[w] | end.inside[w] | start.edge[w] & end.edge[w]).collect()
}

pub fn location_order(block: &[Directive]) -> Vec<(String, String)> {
    counted_location_order(block, &Cell::new(0))
}

fn counted_location_order(block: &[Directive], matches: &Cell<usize>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for server in block.iter().filter(|d| d.name == "server") {
        let locations: Vec<(&Directive, Match, String)> = server.block.iter().flatten().filter(|d| d.name == "location")
            .filter_map(|d| location(&d.args).ok().map(|(kind, path)| (d, kind, path))).collect();
        let regexes: Vec<(&Directive, &BytesRegex, &String)> = locations.iter()
            .filter_map(|(d, kind, path)| if let Match::Regex(re) = kind { Some((*d, re, path)) } else { None }).collect();
        let name = |d: &Directive| d.args.join(" ");
        let (mut every, mut same) = (None, [HashMap::<&str, usize>::new(), HashMap::new()]);
        for (i, (b, _, path)) in regexes.iter().enumerate() {
            let caseless = b.args[0].starts_with("~*");
            let earlier = every.into_iter().chain(same[usize::from(caseless)].get(path.as_str()).copied()).min();
            if CATCH_ALL.contains(&path.as_str()) { every.get_or_insert(i); }
            same[0].entry(path).or_insert(i);
            if caseless { same[1].entry(path).or_insert(i); }
            if let Some((a, _, p)) = earlier.map(|e| &regexes[e]) {
                let what = if CATCH_ALL.contains(&p.as_str()) { "every URI" } else { "every URI it matches" };
                out.push((b.at.clone(), format!("location \"{}\" is never used: location \"{}\" of {} before it matches {what}", name(b), name(a), a.at)));
            }
        }
        let prefixes: HashSet<&str> = locations.iter().filter(|(_, k, _)| matches!(k, Match::Prefix | Match::NoRegex)).map(|(_, _, p)| p.as_str()).collect();
        let exacts: HashSet<&str> = locations.iter().filter(|(_, k, _)| matches!(k, Match::Exact)).map(|(_, _, p)| p.as_str()).collect();
        let tried = Regexes::new(regexes.iter().map(|(_, re, _)| *re).collect(), matches);
        let samples: Vec<[(String, Part); 2]> = regexes.iter().map(|(_, _, p)| {
            let sample = regex_sample(p);
            [format!("a{sample}"), sample].map(|s| { let part = tried.end(&s); (s, part) })
        }).collect();
        let mut alone: Vec<Option<Option<usize>>> = vec![None; samples.len()];
        for (d, kind, path) in &locations {
            if !matches!(kind, Match::Prefix) || path == "/" || d.block.iter().flatten().any(|d| d.name == "location") { continue }
            let longer = |uri: &str| (path.len() + 1..=uri.len()).any(|n| prefixes.contains(&uri[..n]));
            let asked = |u: &str| u.starts_with(path.as_str()) && !u.contains("//") && u.bytes().all(|c| c.is_ascii_graphic() && !b"?#%".contains(&c)) && !longer(u) && !exacts.contains(u);
            let start = tried.start(path);
            let mut bare = None;
            let found = samples.iter().zip(&mut alone).find_map(|(ends, alone)| {
                ends.iter().find_map(|(end, part)| {
                    let possible = joined(&start, part);
                    if possible.iter().all(|&w| w == 0) { return None }
                    let uri = format!("{path}{end}");
                    if !asked(&uri) { return None }
                    tried.first(&uri, &possible).map(|r| (uri, r))
                }).or_else(|| {
                    let (sample, part) = &ends[1];
                    if !asked(sample) { return None }
                    alone.get_or_insert_with(|| tried.first(sample, &part.inside)).map(|r| (sample.clone(), r))
                }).or_else(|| {
                    bare.get_or_insert_with(|| if asked(path) { tried.first(path, &start.inside) } else { None }).map(|r| (path.clone(), r))
                })
            });
            if let Some((uri, r)) = found {
                let (r, _, _) = &regexes[r];
                out.push((d.at.clone(), format!("location \"{}\" of {} answers \"{uri}\" instead of location \"{path}\": nginx tries the regexes before a prefix without \"^~\"", name(r), r.at)));
            }
        }
    }
    out
}

pub fn regex_sample(p: &str) -> String {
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

pub fn skipped_try_files(block: &[Directive]) -> Vec<(String, String)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn http(locations: &[String]) -> Vec<Directive> {
        let text = format!("server {{\n{}\n}}", locations.iter().map(|l| format!("location {l} {{ }}")).collect::<Vec<_>>().join("\n"));
        crate::config::parse(&text, Path::new("t.conf"), &crate::config::tests::Mem(Vec::new())).unwrap()
    }

    fn matched_one_by_one(block: &[Directive]) -> Vec<(String, String)> {
        let locations: Vec<(&Directive, Match, String)> = block[0].block.iter().flatten().filter_map(|d| location(&d.args).ok().map(|(kind, path)| (d, kind, path))).collect();
        let regexes: Vec<(&Directive, &BytesRegex, &String)> = locations.iter().filter_map(|(d, kind, path)| if let Match::Regex(re) = kind { Some((*d, re, path)) } else { None }).collect();
        let first = |u: &str| regexes.iter().find(|(_, re, _)| re.is_match(u.as_bytes(), &Default::default()) == Ok(true));
        let mut out = Vec::new();
        for (d, kind, path) in &locations {
            if !matches!(kind, Match::Prefix) || path == "/" { continue }
            let taken = |u: &str| locations.iter().any(|(_, k, p)| match k {
                Match::Prefix | Match::NoRegex => p.len() > path.len() && u.starts_with(p.as_str()),
                Match::Exact => p == u,
                _ => false,
            });
            let found = regexes.iter().map(|(_, _, p)| regex_sample(p)).find_map(|s| {
                [format!("{path}a{s}"), format!("{path}{s}"), s.clone(), path.clone()].into_iter()
                    .filter(|u| u.starts_with(path.as_str()) && !u.contains("//") && u.bytes().all(|c| c.is_ascii_graphic() && !b"?#%".contains(&c)) && !taken(u))
                    .find_map(|u| first(&u).map(|(r, _, _)| (r.args.join(" "), r.at.clone(), u)))
            });
            if let Some((r, at, uri)) = found { out.push((d.at.clone(), format!("location \"{r}\" of {at} answers \"{uri}\" instead of location \"{path}\": nginx tries the regexes before a prefix without \"^~\""))) }
        }
        out
    }

    #[test]
    fn location_order_gives_what_matching_one_by_one_gives() {
        let paths = ["/a", "/a/", "/ab/c", "/IMG/", "/img", "/x.php", "/a/b1", "/api/v1/", "= /a/b", "= /aa.js", "^~ /img/a", "/ba"];
        let patterns = [
            "\\.php$", "\\.(js|css)$", "^/a/b[0-9]+$", "^/(a|ab)/c", "/v1/[a-z]{2}$", "^/api/(?!v1)", "^/img", "x\\.p", "a/*b", "^/a(/b1)?$", "(b|)1", "[^/]b", "^/[a-z]+/v[12]/", "/(aa|b)a?/",
            "(ab)+c", "^/a$|^/ba$", "\\bimg\\b", "(.)\\1", "^/x.php/", "/a/a", "[aA]\\.js", "^/ab", "%20", "\\Q.php\\E", "b{0}a", "(?i)IMG/A",
        ];
        let mut seed = 7u64;
        let mut next = |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (seed >> 33) as usize % n };
        let mut advised = 0;
        for _ in 0..400 {
            let mut chosen: Vec<String> = Vec::new();
            for _ in 0..2 + next(5) { chosen.push(paths[next(paths.len())].to_string()) }
            for _ in 0..1 + next(5) { chosen.push(format!("{} \"{}\"", ["~", "~*"][next(2)], patterns[next(patterns.len())])) }
            let block = http(&chosen);
            let got: Vec<_> = location_order(&block).into_iter().filter(|(_, what)| !what.contains("is never used")).collect();
            advised += got.len();
            assert_eq!(got, matched_one_by_one(&block), "{chosen:?}");
        }
        assert!(advised > 200, "{advised}");
    }

    #[test]
    fn location_order_matches_grow_with_prefixes_times_regexes() {
        for form in ["^/r{}/[0-9]+$", "^/[a-z]+/r{}/[0-9]+$", "^/(r{}|s{})/x$", "^/a/(?:b|c)\\.e{}x$"] {
            for caseless in ["~", "~*"] {
                for n in [20, 40, 80] {
                    let mut locations: Vec<String> = (0..n).map(|i| format!("/p{i}/")).collect();
                    locations.extend((0..2 * n).map(|i| format!("{caseless} \"{}\"", form.replace("{}", &format!("{i:03}")))));
                    let matches = Cell::new(0);
                    assert!(counted_location_order(&http(&locations), &matches).is_empty());
                    assert!(matches.get() <= 4 * n * 2 * n, "{form} {n}: {}", matches.get());
                }
            }
        }
    }
}
