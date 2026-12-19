use super::*;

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
        given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_lowercase()).collect()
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
        let names = |l: &&Directive| l.name == "listen" && matches!((not_looked_up(host, &l.args[0]).and_then(|n| crate::addr::stand_in(host, n)), addr), (Some(ip), Socket::Inet(a)) if a.ip() == ip);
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
                    conflicts.push((blocks[i].at.clone(), format!("conflicting server name \"{n}\" on {}, ignored", written(blocks[i], addr))));
                    continue;
                }
                keys.into_iter().for_each(|k| { taken.entry(k).or_insert(i); });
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

pub fn location_order(block: &[Directive]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for server in block.iter().filter(|d| d.name == "server") {
        let locations: Vec<(&Directive, Match, String)> = server.block.iter().flatten().filter(|d| d.name == "location")
            .filter_map(|d| location(&d.args).ok().map(|(kind, path)| (d, kind, path))).collect();
        let regexes: Vec<(&Directive, &BytesRegex, &String)> = locations.iter()
            .filter_map(|(d, kind, path)| if let Match::Regex(re) = kind { Some((*d, re, path)) } else { None }).collect();
        let name = |d: &Directive| d.args.join(" ");
        let (mut every, mut same) = (None, [HashMap::<&str, usize>::new(), HashMap::new()]);
        for (i, (b, _, path)) in regexes.iter().enumerate() {
            let caseless = b.args[0] == "~*";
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
        let samples: Vec<String> = regexes.iter().map(|(_, _, p)| regex_sample(p)).collect();
        for (d, kind, path) in &locations {
            if !matches!(kind, Match::Prefix) || path == "/" || d.block.iter().flatten().any(|d| d.name == "location") { continue }
            let longer = |uri: &str| (path.len() + 1..=uri.len()).any(|n| prefixes.contains(&uri[..n]));
            let found = samples.iter().find_map(|s| {
                [format!("{path}a{s}"), format!("{path}{s}"), s.clone(), path.clone()].into_iter().find(|u| {
                    u.starts_with(path.as_str()) && !u.contains("//") && u.bytes().all(|c| c.is_ascii_graphic() && !b"?#%".contains(&c))
                        && !longer(u) && !exacts.contains(u.as_str()) && regexes.iter().any(|(_, re, _)| re.is_match(u.as_bytes(), &Default::default()) == Ok(true))
                })
            });
            if let Some(uri) = found {
                let (r, _, _) = regexes.iter().find(|(_, re, _)| re.is_match(uri.as_bytes(), &Default::default()) == Ok(true)).unwrap();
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
