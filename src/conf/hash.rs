use super::*;

fn hash_number(d: &Directive) -> Result<u64, String> {
    let arg = d.args.first().map_or("", String::as_str);
    if atoi(arg) { Ok(arg.parse().unwrap_or_default()) } else { Err(format!("\"{}\" directive invalid number in {}", d.name, d.at)) }
}

fn hash_numbers(block: &[Directive]) -> Result<(), String> {
    for d in block {
        if d.name.ends_with("_hash_max_size") || d.name.ends_with("_hash_bucket_size") { hash_number(d)?; }
        if let Some(inner) = d.block.as_deref() { if !matches!(d.name.as_str(), "types" | "map" | "geo" | "split_clients") { hash_numbers(inner)? } }
    }
    Ok(())
}

pub(super) fn numbers_and_maps(host: &dyn Host, block: &[Directive]) -> Result<Vec<String>, String> {
    numbers_and_maps_at(host, block).map_err(|(_, e)| e)
}

fn numbers_and_maps_at(host: &dyn Host, block: &[Directive]) -> Result<Vec<String>, (usize, String)> {
    let mut out = Vec::new();
    for (i, d) in block.iter().enumerate() {
        hash_numbers(std::slice::from_ref(d)).map_err(|e| (i, e))?;
        if d.name == "map" { out.extend(map_hash(host, &block[..i], d).map_err(|e| (i, e))?) }
    }
    Ok(out)
}

pub(super) fn hash_error_first(host: &dyn Host, block: &[Directive], e: String) -> String {
    fn holds(d: &Directive, at: &str) -> bool { d.at == at || d.block.iter().flatten().any(|c| holds(c, at)) }
    let Err((i, early)) = numbers_and_maps_at(host, block) else { return e };
    let later = e.rsplit_once(" in ").and_then(|(_, at)| block.iter().rposition(|d| holds(d, at)));
    if later.is_some_and(|k| k > i) { early } else { e }
}

fn hash_bucket(host: &dyn Host, d: Option<&Directive>, default: u64) -> Result<u64, String> {
    let line = host.cacheline();
    Ok(d.map(hash_number).transpose()?.unwrap_or(default).div_ceil(line) * line)
}

pub(super) fn hash_init(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64) -> Result<Option<String>, String> {
    let mut warnings = Vec::new();
    hash_init_into(host, name, keys, max, bucket, &mut warnings)?;
    Ok(warnings.pop())
}

fn hash_init_into(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64, warnings: &mut Vec<String>) -> Result<(), String> {
    let line = host.cacheline();
    if max == 0 { return Err(format!("could not build {name}, you should increase {name}_max_size: 0")) }
    if bucket > 65536 - line { return Err(format!("could not build {name}, too large {name}_bucket_size: {bucket}")) }
    let elt = |len: usize| 8 + (len as u64 + 2).div_ceil(8) * 8;
    let hashed: Vec<(u64, u64)> = keys.iter().flatten()
        .map(|k| (k.bytes().fold(0u64, |h, c| h.wrapping_mul(31).wrapping_add(c.to_ascii_lowercase() as u64)), elt(k.len()))).collect();
    if hashed.iter().any(|&(_, e)| bucket < e + 8) {
        return Err(format!("could not build {name}, you should increase {name}_bucket_size: {bucket}"));
    }
    let room = bucket.wrapping_sub(8);
    let nelts = keys.len() as u64;
    let mut start = (nelts / (room / 16).max(1)).max(1);
    if max > 10000 && nelts > 0 && max / nelts < 100 { start = max - 1000 }
    let fits = |size: u64| {
        let mut test = vec![0u64; size as usize];
        hashed.iter().all(|&(k, e)| { let b = &mut test[(k % size) as usize]; *b += e; *b <= room })
    };
    let size = match (start..=max).find(|&s| fits(s)) {
        Some(size) => size,
        None => {
            warnings.push(format!("could not build optimal {name}, you should increase either {name}_max_size: {max} or {name}_bucket_size: {bucket}; ignoring {name}_bucket_size"));
            max
        }
    };
    let mut test = vec![8u64; size as usize];
    for &(k, e) in &hashed {
        let b = &mut test[(k % size) as usize];
        *b += e;
        if *b > 65536 - line { return Err(format!("could not build {name}, you should increase {name}_max_size: {max}")) }
    }
    Ok(())
}

pub(super) fn wildcard_init(host: &dyn Host, name: &str, names: &[Vec<u8>], max: u64, bucket: u64, out: &mut Vec<String>) -> Result<(), String> {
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
        if !next.is_empty() { wildcard_init(host, name, &next, max, bucket, out)? }
        n = i;
    }
    let curr: Vec<Option<&str>> = curr.iter().map(|k| Some(k.as_str())).collect();
    out.extend(hash_init(host, name, &curr, max, bucket)?);
    Ok(())
}

pub(super) fn block_server_names(d: &Directive) -> Vec<String> {
    let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
    if given.is_empty() { return vec![String::new()] }
    given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_ascii_lowercase()).collect()
}

pub(super) fn server_names_hash(host: &dyn Host, block: &[Directive], names: &[Vec<String>], sockets: &[Vec<(SocketAddr, bool)>]) -> Result<Vec<String>, String> {
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(host, last("server_names_hash_bucket_size"), host.cacheline())?;
    let max = last("server_names_hash_max_size").map(hash_number).transpose()?.unwrap_or(512);
    let mut all: Vec<(SocketAddr, bool)> = Vec::new();
    for a in sockets.iter().flatten() { if !all.contains(a) { all.push(*a) } }
    let mut warnings = Vec::new();
    for socket in all {
        let on: Vec<usize> = (0..sockets.len()).filter(|&i| sockets[i].contains(&socket)).collect();
        if on.len() < 2 { continue }
        let mut keys = HashKeys::default();
        for n in on.iter().flat_map(|&i| &names[i]) { keys.add(n, true) }
        warnings.extend(keys.build(host, "server_names_hash", max, bucket)?);
    }
    Ok(warnings)
}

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

const PROXY_CACHE_HEADERS: [&str; 14] = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade", "If-Modified-Since", "If-Unmodified-Since", "If-None-Match", "If-Match", "Range", "If-Range"];

pub(super) fn level_hashes(host: &dyn Host, block: &[Directive]) -> Result<Vec<String>, String> {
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
    fn cache_on(block: &[Directive]) -> Option<bool> {
        let on = |d: &&Directive| d.args.first().is_some_and(|a| a != "off");
        if let Some(d) = block.iter().find(|d| d.name == "proxy_cache") { return Some(on(&d)) }
        block.iter().find(|d| d.name == "proxy_store").filter(on).map(|_| false)
    }
    fn set<'a>(given: &[&'a str], defaults: &[&'static str]) -> Vec<Option<&'a str>> {
        let defaults = defaults.iter().filter(|h| !given.iter().any(|g| g.eq_ignore_ascii_case(h))).copied();
        given.iter().copied().chain(defaults).map(Some).collect()
    }
    fn sizes_of(host: &dyn Host, block: &[Directive], mut sizes: Sizes) -> Result<Sizes, String> {
        let bucket = |d: &Directive| hash_bucket(host, Some(d), 64);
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
    fn walk<'a>(host: &dyn Host, phase: usize, block: &'a [Directive], sizes: Sizes, server: Option<&[String]>, names: &[String], http: &mut Http<'a>, around: &Headers<'a>, around_cache: (bool, bool), out: &mut Vec<String>) -> Result<(), String> {
        let sizes = sizes_of(host, block, sizes)?;
        let some = |v: &[&'a str]| v.iter().map(|k| Some(*k)).collect::<Vec<_>>();
        let (types_size, proxy_size) = (sizes.types, sizes.proxy);
        let types_hash = |keys: &[Option<&str>]| if phase == 0 { hash_init(host, "types_hash", keys, types_size.0, types_size.1) } else { Ok(None) };
        let proxy_hash = |keys: &[Option<&str>]| if phase == 2 { hash_init(host, "proxy_headers_hash", keys, proxy_size.0, proxy_size.1) } else { Ok(None) };
        let mine = types(block);
        if server.is_some() {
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
        if phase == 1 && !referers.is_empty() {
            let mut keys = HashKeys::default();
            for a in referers.iter().flat_map(|d| &d.args).filter(|a| !a.starts_with('~') && !["none", "blocked"].contains(&a.as_str())) {
                if a == "server_names" { names.iter().for_each(|n| keys.add(n, true)); continue }
                keys.add(a.split('/').next().unwrap_or_default(), true);
            }
            if !keys.is_empty() { out.extend(keys.build(host, "referer_hash", sizes.referer.0, sizes.referer.1)?) }
        }
        for d in block.iter().filter(|d| d.name == "location") {
            walk(host, phase, d.block.as_deref().unwrap_or_default(), sizes, None, names, http, &headers, (cache, cache_built), out)?;
        }
        Ok(())
    }
    let default = 64u64.div_ceil(host.cacheline()) * host.cacheline();
    let sizes = sizes_of(host, block, Sizes { types: (1024, default), referer: (2048, default), proxy: (512, default) })?;
    let set_given = own(block, "proxy_set_header");
    let headers: Headers = (own(block, "proxy_hide_header").unwrap_or_default(), own(block, "proxy_pass_header").unwrap_or_default(), set_given.clone().unwrap_or_default());
    let cache = cache_on(block).unwrap_or(false);
    let mut out = Vec::new();
    for phase in 0..3 {
        let mut http = Http { types: types(block), headers: headers.clone(), set_given: set_given.is_some(), built: [false; 3], cache_built: false };
        for d in block.iter().filter(|d| d.name == "server") {
            let names = block_server_names(d);
            let around = http.headers.clone();
            walk(host, phase, d.block.as_deref().unwrap_or_default(), sizes, Some(&names), &names, &mut http, &around, (cache, false), &mut out)?;
        }
    }
    Ok(out)
}

fn map_hash(host: &dyn Host, before: &[Directive], map: &Directive) -> Result<Vec<String>, String> {
    let bucket = hash_bucket(host, before.iter().find(|d| d.name == "map_hash_bucket_size"), host.cacheline())?;
    let max = before.iter().find(|d| d.name == "map_hash_max_size").map(hash_number).transpose()?.unwrap_or(2048);
    let keys = map_keys(map);
    if keys.is_empty() { return Ok(Vec::new()) }
    keys.build(host, "map_hash", max, bucket)
}

const HTTP_VARIABLES: &[Option<&str>] = &[
    Some("http_host"), Some("http_user_agent"), Some("http_referer"), Some("http_via"), Some("http_x_forwarded_for"), Some("http_cookie"),
    Some("content_length"), Some("content_type"), Some("host"), Some("binary_remote_addr"), Some("remote_addr"), Some("remote_port"),
    Some("proxy_protocol_addr"), Some("proxy_protocol_port"), Some("proxy_protocol_server_addr"), Some("proxy_protocol_server_port"),
    Some("server_addr"), Some("server_port"), Some("server_protocol"), Some("scheme"), Some("https"), Some("request_port"), Some("is_request_port"),
    Some("request_uri"), Some("uri"), Some("document_uri"), Some("request"), Some("document_root"), Some("realpath_root"), Some("query_string"),
    Some("args"), Some("is_args"), Some("request_filename"), Some("server_name"), Some("request_method"), Some("remote_user"), Some("bytes_sent"),
    Some("body_bytes_sent"), Some("pipe"), Some("request_completion"), Some("request_body"), Some("request_body_file"), Some("request_length"),
    Some("request_time"), Some("request_id"), Some("status"), Some("sent_http_content_type"), Some("sent_http_content_length"),
    Some("sent_http_location"), Some("sent_http_last_modified"), Some("sent_http_connection"), Some("sent_http_keep_alive"),
    Some("sent_http_transfer_encoding"), Some("sent_http_cache_control"), Some("sent_http_link"), Some("limit_rate"), Some("connection"),
    Some("connection_requests"), Some("connection_time"), Some("nginx_version"), Some("hostname"), Some("pid"), Some("msec"), Some("time_iso8601"),
    Some("time_local"), Some("tcpinfo_rtt"), Some("tcpinfo_rttvar"), Some("tcpinfo_snd_cwnd"), Some("tcpinfo_rcv_space"),
    Some("upstream_addr"), Some("upstream_status"), Some("upstream_connect_time"), Some("upstream_header_time"), Some("upstream_response_time"),
    Some("upstream_response_length"), Some("upstream_bytes_received"), Some("upstream_bytes_sent"), Some("upstream_cache_status"), None, None,
    Some("msie"), Some("modern_browser"), Some("ancient_browser"), None, None, None, Some("limit_conn_status"), Some("limit_req_status"),
    None, None, None, None, None, None, Some("realip_remote_addr"), Some("realip_remote_port"), Some("date_local"), Some("date_gmt"),
    Some("ssl_protocol"), Some("ssl_cipher"), Some("ssl_ciphers"), Some("ssl_curve"), Some("ssl_curves"), Some("ssl_sigalg"), Some("ssl_session_id"),
    Some("ssl_session_reused"), Some("ssl_early_data"), Some("ssl_server_name"), Some("ssl_alpn_protocol"), Some("ssl_ech_status"),
    Some("ssl_ech_outer_server_name"), Some("ssl_client_cert"), Some("ssl_client_raw_cert"), Some("ssl_client_escaped_cert"), Some("ssl_client_s_dn"),
    Some("ssl_client_i_dn"), Some("ssl_client_s_dn_legacy"), Some("ssl_client_i_dn_legacy"), Some("ssl_client_serial"), Some("ssl_client_fingerprint"),
    Some("ssl_client_verify"), Some("ssl_client_v_start"), Some("ssl_client_v_end"), Some("ssl_client_v_remain"), Some("ssl_client_sigalg"),
    Some("connections_active"), Some("connections_reading"), Some("connections_writing"), Some("connections_waiting"), Some("http2"), Some("http3"),
    Some("secure_link"), Some("secure_link_expires"), Some("uid_got"), Some("uid_set"), Some("uid_reset"), Some("slice_range"), None, Some("invalid_referer"),
];

const STREAM_VARIABLES: &[Option<&str>] = &[
    Some("binary_remote_addr"), Some("remote_addr"), Some("remote_port"), Some("proxy_protocol_addr"), Some("proxy_protocol_port"),
    Some("proxy_protocol_server_addr"), Some("proxy_protocol_server_port"), Some("server_addr"), Some("server_port"), Some("server_name"),
    Some("bytes_sent"), Some("bytes_received"), Some("session_time"), Some("status"), Some("connection"), Some("nginx_version"), Some("hostname"),
    Some("pid"), Some("msec"), Some("time_iso8601"), Some("time_local"), Some("protocol"), Some("limit_conn_status"), Some("realip_remote_addr"),
    Some("realip_remote_port"), Some("ssl_protocol"), Some("ssl_cipher"), Some("ssl_ciphers"), Some("ssl_curve"), Some("ssl_curves"), Some("ssl_sigalg"),
    Some("ssl_session_id"), Some("ssl_session_reused"), Some("ssl_server_name"), Some("ssl_alpn_protocol"), Some("ssl_ech_status"),
    Some("ssl_ech_outer_server_name"), Some("ssl_client_cert"), Some("ssl_client_raw_cert"), Some("ssl_client_escaped_cert"), Some("ssl_client_s_dn"),
    Some("ssl_client_i_dn"), Some("ssl_client_serial"), Some("ssl_client_fingerprint"), Some("ssl_client_verify"), Some("ssl_client_v_start"),
    Some("ssl_client_v_end"), Some("ssl_client_v_remain"), Some("ssl_client_sigalg"), Some("ssl_preread_protocol"), Some("ssl_preread_server_name"),
    Some("ssl_preread_alpn_protocols"), Some("upstream_addr"), Some("upstream_bytes_sent"), Some("upstream_connect_time"),
    Some("upstream_first_byte_time"), Some("upstream_session_time"), Some("upstream_bytes_received"),
];

fn captures(text: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(p) = rest.find("(?") {
        rest = &rest[p + 2..];
        let (open, close) = match rest.as_bytes().first() {
            Some(b'<') => (1, '>'),
            Some(b'P') if rest.as_bytes().get(1) == Some(&b'<') => (2, '>'),
            Some(b'\'') => (1, '\''),
            _ => continue,
        };
        let Some(end) = rest[open..].find(close) else { continue };
        let name = &rest[open..open + end];
        if !name.is_empty() && !name.starts_with(['=', '!']) { out.push(name.to_ascii_lowercase()) }
    }
}

pub(super) fn variables_hash(host: &dyn Host, block: &[Directive], stream: bool, warnings: &mut Vec<String>) -> Result<(), String> {
    fn made(block: &[Directive], out: &mut Vec<String>) {
        for d in block {
            let name = match d.name.as_str() {
                "set" | "auth_request_set" | "perl_set" | "js_set" => d.args.first(),
                "map" | "split_clients" => d.args.get(1),
                "geo" => d.args.last(),
                _ => None,
            };
            if let Some(n) = name.and_then(|n| n.strip_prefix('$')) { out.push(n.to_ascii_lowercase()) }
            for a in &d.args { captures(a, out) }
            if let Some(b) = d.block.as_deref() {
                if matches!(d.name.as_str(), "map" | "geo" | "split_clients" | "types") {
                    if d.name == "map" { for e in b { captures(&e.name, out) } }
                } else {
                    made(b, out)
                }
            }
        }
    }
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(host, last("variables_hash_bucket_size"), 64)?;
    let max = last("variables_hash_max_size").map(hash_number).transpose()?.unwrap_or(1024);
    let mut defined = Vec::new();
    made(block, &mut defined);
    let mut keys: Vec<Option<&str>> = (if stream { STREAM_VARIABLES } else { HTTP_VARIABLES }).to_vec();
    for n in &defined { if !keys.contains(&Some(n.as_str())) { keys.push(Some(n.as_str())) } }
    hash_init_into(host, "variables_hash", &keys, max, bucket, warnings)
}
