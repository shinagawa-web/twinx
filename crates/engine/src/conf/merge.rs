use super::http_block::cache_tag;
use crate::config::Directive;
use crate::units::{atoi, check_buffers, size};

type Around<'a> = Vec<&'a [Directive]>;

fn inside(d: &Directive) -> &[Directive] {
    d.block.as_deref().unwrap_or_default()
}

fn effective<'a>(around: &Around<'a>, name: &str) -> Option<&'a Directive> {
    around.iter().rev().find_map(|b| b.iter().rfind(|d| d.name == name))
}

fn sized(around: &Around, name: &str) -> Result<Option<u64>, ()> {
    effective(around, name).map(|d| d.args.last().and_then(|a| size(a).ok()).ok_or(())).transpose()
}

fn numbered(around: &Around, name: &str, default: (u64, u64)) -> Result<(u64, u64), ()> {
    let Some(d) = effective(around, name) else { return Ok(default) };
    let [n, each] = &d.args[..] else { return Err(()) };
    let n = Some(n).filter(|n| atoi(n)).and_then(|n| n.parse().ok()).filter(|n| *n > 0);
    n.zip(size(each).ok().filter(|s| *s > 0)).ok_or(())
}

fn levels<'a>(around: Around<'a>, out: &mut Vec<Around<'a>>) {
    let own = around.last().copied().unwrap_or_default();
    out.push(around.clone());
    for d in own.iter().filter(|d| d.name == "location") {
        levels([&around[..], &[inside(d)]].concat(), out);
    }
}

fn small_header_buffers(server: &Around) -> Result<Option<String>, ()> {
    let (_, buffer) = numbered(server, "large_client_header_buffers", (4, 8 << 10))?;
    let pool = sized(server, "connection_pool_size")?.unwrap_or(512);
    Ok((buffer < pool).then(|| "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\"".into()))
}

fn bad_buffers(level: &Around, module: &str) -> Result<Option<String>, ()> {
    let named = |name: &str| sized(level, &format!("{module}_{name}"));
    let first = named("buffer_size")?.unwrap_or(4 << 10);
    let all = numbered(level, &format!("{module}_buffers"), (8, 4 << 10))?;
    let limits = (named("busy_buffers_size")?, named("temp_file_write_size")?, named("max_temp_file_size")?.unwrap_or(1 << 30));
    Ok(check_buffers(module, (first, all), limits).err())
}

fn unknown_zone(http: &[Directive], level: &Around, module: &str) -> Option<String> {
    let directive = format!("{module}_cache");
    let zone = effective(level, &directive)?.args.first().filter(|z| *z != "off" && !z.contains('$'))?;
    let declares = |d: &Directive| cache_tag(&d.name) == module && d.name.ends_with("_cache_path")
        && d.args.iter().filter_map(|a| a.strip_prefix("keys_zone=")).any(|z| z.split(':').next() == Some(zone));
    (!http.iter().any(declares)).then(|| format!("\"{directive}\" zone \"{zone}\" is unknown"))
}

fn mixed_secure_link(level: &Around) -> Option<String> {
    let own = |name: &str| level.last().is_some_and(|b| b.iter().any(|d| d.name == name));
    (own("secure_link_secret") && (own("secure_link") || own("secure_link_md5")))
        .then(|| "\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\"".into())
}

fn small_header_buffers_in(http: &[Directive]) -> Result<Option<String>, ()> {
    for server in http.iter().filter(|d| d.name == "server") {
        if let Some(e) = small_header_buffers(&vec![http, inside(server)])? { return Ok(Some(e)) }
    }
    Ok(None)
}

pub fn core_merge_error(http: &[Directive]) -> Option<String> {
    small_header_buffers_in(http).ok().flatten()
}

pub fn merge_error(http: &[Directive], end: &str, default_temp: &mut dyn FnMut(&str) -> Option<String>) -> Option<String> {
    let servers: Vec<Around> = http.iter().filter(|d| d.name == "server").map(|s| vec![http, inside(s)]).collect();
    let mut all = Vec::new();
    servers.iter().for_each(|s| levels(s.clone(), &mut all));
    let at_end = |e: String| format!("{e} in {end}");
    let mut temp = |level: &Around, module: &str| {
        let defaulted = level.len() == 2 && effective(level, &format!("{module}_temp_path")).is_none();
        defaulted.then(|| default_temp(module)).flatten()
    };
    let mut read = || -> Result<Option<String>, ()> {
        for server in &servers {
            if let Some(e) = small_header_buffers(server)?.map(at_end).or_else(|| temp(server, "client_body")) { return Ok(Some(e)) }
        }
        for module in ["proxy", "fastcgi", "uwsgi", "scgi"] {
            for level in &all {
                let found = bad_buffers(level, module)?.map(at_end).or_else(|| temp(level, module)).or_else(|| unknown_zone(http, level, module).map(at_end));
                if found.is_some() { return Ok(found) }
            }
        }
        Ok(all.iter().find_map(mixed_secure_link).map(at_end))
    };
    read().ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;
    use crate::config::tests::Mem;

    fn error(http: &str) -> Option<String> {
        with_temp(http, "").map(|e| e.strip_suffix(" in end").unwrap().to_string())
    }

    fn with_temp(http: &str, taken: &str) -> Option<String> {
        let http = parse(http, std::path::Path::new("t"), &Mem(Vec::new())).unwrap();
        merge_error(&http, "end", &mut |module| (module == taken).then(|| format!("{module} path")))
    }

    #[test]
    fn a_default_temp_path_comes_after_the_buffers_of_its_server_and_before_its_zone_and_locations() {
        let modules = ["proxy", "fastcgi", "uwsgi", "scgi"];
        for (i, temp) in modules.iter().enumerate() {
            let path = Some(format!("{temp} path"));
            for (j, sized) in modules.iter().enumerate() {
                let bad = format!("{sized}_buffers 1 4k;");
                let buffers = Some(format!("there must be at least 2 \"{sized}_buffers\" in end"));
                let (outer, inner) = (if j <= i { &buffers } else { &path }, if j < i { &buffers } else { &path });
                assert_eq!(with_temp(&format!("{bad} server {{ }}"), temp), *outer, "{temp} {sized}");
                assert_eq!(with_temp(&format!("server {{ {bad} }}"), temp), *outer, "{temp} {sized}");
                assert_eq!(with_temp(&format!("server {{ location / {{ {bad} }} }}"), temp), *inner, "{temp} {sized}");
                assert_eq!(with_temp(&format!("server {{ }} server {{ {bad} }}"), temp), *inner, "{temp} {sized}");
                assert_eq!(with_temp(&format!("{temp}_temp_path /t; server {{ {bad} }}"), temp), buffers, "{temp} {sized}");
            }
            assert_eq!(with_temp(&format!("server {{ {temp}_cache z; }}"), temp), path);
        }
    }

    #[test]
    fn modules_merge_in_turn_over_every_server_and_location() {
        let large = "server { connection_pool_size 16k; }";
        let (proxy, scgi) = ("location /p { proxy_buffers 1 4k; }", "location /s { scgi_buffers 1 4k; }");
        let secure = "location /l { secure_link_secret s; secure_link $arg_h; }";
        let pool = "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\"";
        assert_eq!(error(&format!("server {{ {proxy} }} {large}")).as_deref(), Some(pool));
        assert_eq!(error(&format!("server {{ {secure} {scgi} }} server {{ {proxy} }}")).as_deref(), Some("there must be at least 2 \"proxy_buffers\""));
        assert_eq!(error(&format!("server {{ {secure} }} server {{ {scgi} }}")).as_deref(), Some("there must be at least 2 \"scgi_buffers\""));
        assert!(error(&format!("server {{ {secure} }}")).unwrap().starts_with("\"secure_link_secret\" cannot be mixed"));
    }

    #[test]
    fn values_come_from_the_blocks_around() {
        assert_eq!(error("proxy_buffer_size 64k; server { proxy_buffers 40 4k; }"), None);
        assert!(error("proxy_buffer_size 64k; server { location / { } }").unwrap().starts_with("\"proxy_busy_buffers_size\" must be less than"));
        assert_eq!(error("proxy_buffers 1 4k;"), None);
        assert_eq!(error("proxy_buffers 1 x; server { }"), None);
    }

    #[test]
    fn a_cache_zone_is_known_when_the_same_module_declares_it() {
        assert_eq!(error("server { proxy_cache z; } proxy_cache_path /c keys_zone=z:1m;"), None);
        assert_eq!(error("proxy_cache z; server { proxy_cache off; }"), None);
        assert_eq!(error("proxy_cache z; server { }").as_deref(), Some("\"proxy_cache\" zone \"z\" is unknown"));
    }
}
