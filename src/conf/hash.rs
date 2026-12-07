//! The hash module: the free functions that check the hash sizes of server names, maps, variables, types and proxied headers, as nginx builds its hashes.

use super::*;

/// The size of a CPU cache line, which nginx rounds `server_names_hash_bucket_size` up to: on
/// Linux it asks the system as nginx does, and takes 64 when the system does not say.
pub(super) fn cacheline() -> u64 {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: sysconf only reads a value of the system.
    let size = unsafe { libc::sysconf(libc::_SC_LEVEL1_DCACHE_LINESIZE) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let size = 0;
    if size > 0 { size as u64 } else { 64 }
}

/// The value of a `*_hash_max_size` or `*_hash_bucket_size` directive, a plain number as nginx's
/// ngx_conf_set_num_slot() reads it: digits only, no sign and no unit.
fn hash_number(d: &Directive) -> Result<u64, String> {
    if atoi(&d.args[0]) { Ok(d.args[0].parse().unwrap_or_default()) } else { Err(format!("\"{}\" directive invalid number in {}", d.name, d.at)) }
}

/// Checks every `*_hash_max_size` and `*_hash_bucket_size` value at every level before any hash
/// is built, as nginx reads them all while it parses the file.
pub(super) fn hash_numbers(block: &[Directive]) -> Result<(), String> {
    for d in block {
        if d.name.ends_with("_hash_max_size") || d.name.ends_with("_hash_bucket_size") { hash_number(d)?; }
        if let Some(inner) = d.block.as_deref() { if !matches!(d.name.as_str(), "types" | "map" | "geo" | "split_clients") { hash_numbers(inner)? } }
    }
    Ok(())
}

/// The size of a bucket as nginx keeps it: the given number, or the default, rounded up to the
/// cache line.
fn hash_bucket(d: Option<&Directive>, default: u64) -> Result<u64, String> {
    let line = cacheline();
    Ok(d.map(hash_number).transpose()?.unwrap_or(default).div_ceil(line) * line)
}

/// nginx's ngx_hash_init(): refuses a maximum size of 0, a bucket larger than 64k less a cache
/// line, or one that a key does not fit in; finds the smallest number of buckets, from its start
/// up to the maximum size, that holds every key, and warns when none does and takes the maximum
/// size, then refuses when a bucket of that grows past 64k less a cache line. A key of None is
/// one that nginx counts but leaves out (a hidden header that proxy_pass_header lets through).
pub(super) fn hash_init(name: &str, keys: &[Option<&str>], max: u64, bucket: u64) -> Result<Option<String>, String> {
    let line = cacheline();
    if max == 0 { return Err(format!("could not build {name}, you should increase {name}_max_size: 0")) }
    if bucket > 65536 - line { return Err(format!("could not build {name}, too large {name}_bucket_size: {bucket}")) }
    // NGX_HASH_ELT_SIZE: a pointer, then the name with its length, aligned to a pointer.
    let elt = |len: usize| 8 + (len as u64 + 2).div_ceil(8) * 8;
    let hashed: Vec<(u64, u64)> = keys.iter().flatten()
        .map(|k| (k.bytes().fold(0u64, |h, c| h.wrapping_mul(31).wrapping_add(c.to_ascii_lowercase() as u64)), elt(k.len()))).collect();
    if hashed.iter().any(|&(_, e)| bucket < e + 8) {
        return Err(format!("could not build {name}, you should increase {name}_bucket_size: {bucket}"));
    }
    // Unsigned in nginx: a bucket of 0, which no key fits in, leaves a huge room.
    let room = bucket.wrapping_sub(8);
    let nelts = keys.len() as u64;
    let mut start = (nelts / (room / 16).max(1)).max(1);
    if max > 10000 && nelts > 0 && max / nelts < 100 { start = max - 1000 }
    let fits = |size: u64| {
        let mut test = vec![0u64; size as usize];
        hashed.iter().all(|&(k, e)| { let b = &mut test[(k % size) as usize]; *b += e; *b <= room })
    };
    let (size, warning) = match (start..=max).find(|&s| fits(s)) {
        Some(size) => (size, None),
        None => (max, Some(format!("could not build optimal {name}, you should increase either {name}_max_size: {max} or {name}_bucket_size: {bucket}; ignoring {name}_bucket_size"))),
    };
    let mut test = vec![8u64; size as usize];
    for &(k, e) in &hashed {
        let b = &mut test[(k % size) as usize];
        *b += e;
        if *b > 65536 - line { return Err(format!("could not build {name}, you should increase {name}_max_size: {max}")) }
    }
    Ok(warning)
}

/// nginx's ngx_hash_wildcard_init(): a hash of the first labels of the names, and below each
/// label one of the rest of the names that start with it, deepest first.
pub(super) fn wildcard_init(name: &str, names: &[Vec<u8>], max: u64, bucket: u64, out: &mut Vec<String>) -> Result<(), String> {
    let mut curr: Vec<String> = Vec::new();
    let mut n = 0;
    while n < names.len() {
        let key = &names[n];
        let (label, dot) = match key.iter().position(|&c| c == b'.') { Some(p) => (p, true), None => (key.len(), false) };
        curr.push(String::from_utf8_lossy(&key[..label]).into_owned());
        let len = label + usize::from(dot);
        let mut next: Vec<Vec<u8>> = Vec::new();
        if key.len() != len { next.push(key[len..].to_vec()) }
        let mut i = n + 1;
        while i < names.len() {
            let other = &names[i];
            if other.len() < len || other[..len] != key[..len] { break }
            if !dot && other.len() > len && other[len] != b'.' { break }
            next.push(other.get(label + 1..).unwrap_or_default().to_vec());
            i += 1;
        }
        if !next.is_empty() { wildcard_init(name, &next, max, bucket, out)? }
        n = i;
    }
    let curr: Vec<Option<&str>> = curr.iter().map(|k| Some(k.as_str())).collect();
    out.extend(hash_init(name, &curr, max, bucket)?);
    Ok(())
}

/// The names of a server block as nginx puts them into its hashes: its exact and wildcard names,
/// or "" for a server without `server_name`; regular expressions are apart. nginx 1.30.6's
/// referer module takes them as they are at merge, after the core module's merge has added the
/// "", so `valid_referers server_names` takes them all, wherever `server_name` is.
pub(super) fn block_server_names(d: &Directive) -> Vec<String> {
    let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
    if given.is_empty() { return vec![String::new()] }
    given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_ascii_lowercase()).collect()
}

/// Builds the server names hash of each address that two or more servers listen on, as nginx's
/// ngx_http_server_names() and ngx_stream_server_names() do: the exact names, and the head and
/// tail wildcards, each with ngx_hash_init(); a name that a server before took is left out.
pub(super) fn server_names_hash(block: &[Directive], names: &[Vec<String>], sockets: &[Vec<(SocketAddr, bool)>]) -> Result<Vec<String>, String> {
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(last("server_names_hash_bucket_size"), cacheline())?;
    let max = last("server_names_hash_max_size").map(hash_number).transpose()?.unwrap_or(512);
    let mut all: Vec<(SocketAddr, bool)> = Vec::new();
    for a in sockets.iter().flatten() { if !all.contains(a) { all.push(*a) } }
    let mut warnings = Vec::new();
    for socket in all {
        let on: Vec<usize> = (0..sockets.len()).filter(|&i| sockets[i].contains(&socket)).collect();
        if on.len() < 2 { continue }
        let mut keys = HashKeys::default();
        for n in on.iter().flat_map(|&i| &names[i]) { keys.add(n, true) }
        warnings.extend(keys.build("server_names_hash", max, bucket)?);
    }
    Ok(warnings)
}

/// The keys of a map's hash: its names without a leading backslash, but for regular expressions,
/// `default`, `hostnames`, `include` and `volatile`; with `hostnames`, wildcards too.
fn map_keys(map: &Directive) -> HashKeys {
    let entries = map.block.as_deref().unwrap_or_default();
    let hostnames = entries.iter().any(|e| e.name == "hostnames" && e.args.is_empty());
    let mut keys = HashKeys::default();
    for e in entries.iter().filter(|e| !e.name.starts_with('~') && !matches!(e.name.as_str(), "default" | "hostnames" | "include" | "volatile")) {
        keys.add(e.name.strip_prefix('\\').unwrap_or(&e.name), hostnames);
    }
    keys
}

/// The headers nginx's proxy module hides by default, and those it sets by default.
const PROXY_HIDE_HEADERS: [&str; 8] = ["Date", "Server", "X-Pad", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate", "X-Accel-Buffering", "X-Accel-Charset"];

const PROXY_SET_HEADERS: [&str; 8] = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade"];

/// The headers nginx's proxy module sets by default on a request it may cache
/// (ngx_http_proxy_cache_headers).
const PROXY_CACHE_HEADERS: [&str; 14] = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade", "If-Modified-Since", "If-Unmodified-Since", "If-None-Match", "If-Match", "Range", "If-Range"];

/// Builds the hashes nginx builds per level of the http block with ngx_hash_init() when it merges
/// the levels: the types hash (the types of the level, those of the http block, or the three
/// default ones), the proxy module's hidden headers and set headers hashes (with `proxy_cache`
/// on, a second set headers hash of the headers for a request it may cache), the valid_referers
/// hash, and each map's hash. A level builds a hash of its own keys; the servers that take the
/// keys of the http block share one hash, built with the sizes of the first of them; a location
/// without keys of its own takes the hash of the level around it. nginx builds no hash of the
/// http block's own valid_referers.
pub(super) fn level_hashes(block: &[Directive]) -> Result<Vec<String>, String> {
    #[derive(Clone, Copy)]
    struct Sizes { types: (u64, u64), referer: (u64, u64), proxy: (u64, u64) }
    type Headers<'a> = (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>);
    struct Http<'a> { types: Option<Vec<&'a str>>, headers: Headers<'a>, set_given: bool, built: [bool; 3], cache_built: bool }
    fn own<'a>(block: &'a [Directive], name: &str) -> Option<Vec<&'a str>> {
        let found: Vec<&Directive> = block.iter().filter(|d| d.name == name).collect();
        (!found.is_empty()).then(|| found.iter().flat_map(|d| d.args.first()).map(String::as_str).collect())
    }
    fn types(block: &[Directive]) -> Option<Vec<&str>> {
        let found: Vec<&Directive> = block.iter().filter(|d| d.name == "types").collect();
        if found.is_empty() { return None }
        let mut exts: Vec<&str> = Vec::new();
        for e in found.iter().flat_map(|d| d.block.iter().flatten()).flat_map(|t| &t.args) {
            if !exts.iter().any(|x| x.eq_ignore_ascii_case(e)) { exts.push(e) }
        }
        Some(exts)
    }
    fn hide<'a>(hidden: &[&'a str], passed: &[&str]) -> Vec<Option<&'a str>> {
        let mut keys: Vec<&str> = PROXY_HIDE_HEADERS.to_vec();
        for h in hidden { if !keys.iter().any(|k| k.eq_ignore_ascii_case(h)) { keys.push(h) } }
        keys.into_iter().map(|k| (!passed.iter().any(|p| p.eq_ignore_ascii_case(k))).then_some(k)).collect()
    }
    /// Whether the level turns proxy_cache on or off: `proxy_store` on turns it off.
    fn cache_on(block: &[Directive]) -> Option<bool> {
        let on = |d: &&Directive| d.args.first().is_some_and(|a| a != "off");
        if let Some(d) = block.iter().find(|d| d.name == "proxy_cache") { return Some(on(&d)) }
        block.iter().find(|d| d.name == "proxy_store").filter(on).map(|_| false)
    }
    fn set<'a>(given: &[&'a str], defaults: &[&'static str]) -> Vec<Option<&'a str>> {
        let defaults = defaults.iter().filter(|h| !given.iter().any(|g| g.eq_ignore_ascii_case(h))).copied();
        given.iter().copied().chain(defaults).map(Some).collect()
    }
    fn sizes_of(block: &[Directive], mut sizes: Sizes) -> Result<Sizes, String> {
        let bucket = |d: &Directive| hash_bucket(Some(d), 64);
        for d in block {
            match d.name.as_str() {
                "types_hash_bucket_size" => sizes.types.1 = bucket(d)?,
                "types_hash_max_size" => sizes.types.0 = hash_number(d)?,
                "referer_hash_bucket_size" => sizes.referer.1 = bucket(d)?,
                "referer_hash_max_size" => sizes.referer.0 = hash_number(d)?,
                "proxy_headers_hash_bucket_size" => sizes.proxy.1 = bucket(d)?,
                "proxy_headers_hash_max_size" => sizes.proxy.0 = hash_number(d)?,
                _ => {}
            }
        }
        Ok(sizes)
    }
    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(block: &'a [Directive], sizes: Sizes, server: Option<&[String]>, names: &[String], http: &mut Http<'a>, around: &Headers<'a>, around_cache: (bool, bool), out: &mut Vec<String>) -> Result<(), String> {
        let sizes = sizes_of(block, sizes)?;
        let some = |v: &[&'a str]| v.iter().map(|k| Some(*k)).collect::<Vec<_>>();
        let (types_size, proxy_size) = (sizes.types, sizes.proxy);
        let types_hash = |keys: &[Option<&str>]| hash_init("types_hash", keys, types_size.0, types_size.1);
        let proxy_hash = |keys: &[Option<&str>]| hash_init("proxy_headers_hash", keys, proxy_size.0, proxy_size.1);
        let mine = types(block);
        if server.is_some() {
            // The http block's types are built by the first server, whatever its own.
            if let Some(t) = http.types.as_ref().filter(|_| !http.built[0]) {
                out.extend(types_hash(&some(t))?);
                http.built[0] = true;
            }
            match (&mine, &http.types) {
                (Some(t), _) => out.extend(types_hash(&some(t))?),
                (None, None) => out.extend(types_hash(&[Some("html"), Some("gif"), Some("jpg")])?),
                (None, Some(_)) => {}
            }
        } else if let Some(t) = &mine {
            out.extend(types_hash(&some(t))?);
        }
        let (hidden, passed, given) = (own(block, "proxy_hide_header"), own(block, "proxy_pass_header"), own(block, "proxy_set_header"));
        let mut headers = around.clone();
        if hidden.is_some() || passed.is_some() {
            headers.0 = hidden.unwrap_or_else(|| around.0.clone());
            headers.1 = passed.unwrap_or_else(|| around.1.clone());
            out.extend(proxy_hash(&hide(&headers.0, &headers.1))?);
        } else if server.is_some() && !http.built[1] {
            out.extend(proxy_hash(&hide(&headers.0, &headers.1))?);
            http.built[1] = true;
        }
        // With proxy_cache on, nginx builds a second set headers hash, which goes along with the
        // first: a level that takes the set headers of the level around takes it too, built or
        // not, and the first server that takes those of the http block gives it back to it. A
        // server takes them only when the http block has proxy_set_header of its own: without,
        // nginx leaves the http block's unset while the server's become none, which differ, so
        // each server builds its own.
        let cache = cache_on(block).unwrap_or(around_cache.0);
        let (mut cache_built, mut give_back) = (around_cache.1, false);
        if let Some(given) = given {
            headers.2 = given;
            out.extend(proxy_hash(&set(&headers.2, &PROXY_SET_HEADERS))?);
            cache_built = false;
        } else if server.is_some() && !(http.set_given && http.built[2]) {
            out.extend(proxy_hash(&set(&headers.2, &PROXY_SET_HEADERS))?);
            (cache_built, give_back) = (false, http.set_given);
        } else if server.is_some() {
            cache_built = http.cache_built;
        }
        if cache && !cache_built {
            out.extend(proxy_hash(&set(&headers.2, &PROXY_CACHE_HEADERS))?);
            cache_built = true;
        }
        if give_back {
            http.built[2] = true;
            http.cache_built = cache_built;
        }
        let names = server.unwrap_or(names);
        let referers: Vec<&Directive> = block.iter().filter(|d| d.name == "valid_referers").collect();
        if !referers.is_empty() {
            let mut keys = HashKeys::default();
            for a in referers.iter().flat_map(|d| &d.args).filter(|a| !a.starts_with('~') && !["none", "blocked"].contains(&a.as_str())) {
                if a == "server_names" { names.iter().for_each(|n| keys.add(n, true)); continue }
                keys.add(a.split('/').next().unwrap_or_default(), true);
            }
            if !keys.is_empty() { out.extend(keys.build("referer_hash", sizes.referer.0, sizes.referer.1)?) }
        }
        for d in block.iter().filter(|d| d.name == "location") {
            walk(d.block.as_deref().unwrap_or_default(), sizes, None, names, http, &headers, (cache, cache_built), out)?;
        }
        Ok(())
    }
    let default = 64u64.div_ceil(cacheline()) * cacheline();
    let sizes = sizes_of(block, Sizes { types: (1024, default), referer: (2048, default), proxy: (512, default) })?;
    let set_given = own(block, "proxy_set_header");
    let headers: Headers = (own(block, "proxy_hide_header").unwrap_or_default(), own(block, "proxy_pass_header").unwrap_or_default(), set_given.clone().unwrap_or_default());
    let mut http = Http { types: types(block), headers: headers.clone(), set_given: set_given.is_some(), built: [false; 3], cache_built: false };
    let cache = cache_on(block).unwrap_or(false);
    let mut out = Vec::new();
    for d in block.iter().filter(|d| d.name == "server") {
        let names = block_server_names(d);
        let around = http.headers.clone();
        walk(d.block.as_deref().unwrap_or_default(), sizes, Some(&names), &names, &mut http, &around, (cache, false), &mut out)?;
    }
    out.extend(map_hashes(block)?);
    Ok(out)
}

/// Builds the hash of each map of an http or stream block, as nginx's ngx_http_map_block() and
/// ngx_stream_map() do with ngx_hash_init() and the block's `map_hash_*` sizes.
pub(super) fn map_hashes(block: &[Directive]) -> Result<Vec<String>, String> {
    let bucket = hash_bucket(block.iter().rfind(|d| d.name == "map_hash_bucket_size"), cacheline())?;
    let max = block.iter().rfind(|d| d.name == "map_hash_max_size").map(hash_number).transpose()?.unwrap_or(2048);
    let mut out = Vec::new();
    for map in block.iter().filter(|d| d.name == "map") {
        let keys = map_keys(map);
        if !keys.is_empty() { out.extend(keys.build("map_hash", max, bucket)?) }
    }
    Ok(out)
}

/// Checks the variables hash of an http or stream block, which nginx builds of every variable it
/// knows with ngx_hash_init() (ngx_http_variables_init_vars(), ngx_stream_variables_init_vars()):
/// a maximum size of 0, a bucket too large, or one that the name of a variable the configuration
/// makes does not fit in (nginx's own names all fit in a bucket of one cache line). twinx does not
/// know the full list of the reference nginx's variables, so it cannot tell when they fit in no
/// hash of the maximum size.
pub(super) fn variables_hash(block: &[Directive]) -> Result<(), String> {
    fn made<'a>(block: &'a [Directive], out: &mut Vec<&'a str>) {
        for d in block {
            let name = match d.name.as_str() {
                "set" | "auth_request_set" | "perl_set" | "js_set" => d.args.first(),
                "map" | "split_clients" => d.args.get(1),
                "geo" => d.args.last(),
                _ => None,
            };
            if let Some(n) = name.and_then(|n| n.strip_prefix('$')) { if !out.contains(&n) { out.push(n) } }
            if !matches!(d.name.as_str(), "map" | "geo" | "split_clients" | "types") { if let Some(b) = d.block.as_deref() { made(b, out) } }
        }
    }
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(last("variables_hash_bucket_size"), 64)?;
    let max = last("variables_hash_max_size").map(hash_number).transpose()?.unwrap_or(1024);
    let mut names = vec!["request_uri"];
    made(block, &mut names);
    if max == 0 { return Err("could not build variables_hash, you should increase variables_hash_max_size: 0".into()) }
    if bucket > 65536 - cacheline() { return Err(format!("could not build variables_hash, too large variables_hash_bucket_size: {bucket}")) }
    if names.iter().any(|n| bucket < 16 + (n.len() as u64 + 2).div_ceil(8) * 8) {
        return Err(format!("could not build variables_hash, you should increase variables_hash_bucket_size: {bucket}"));
    }
    Ok(())
}
