//! The http module: the free functions that read other core http directives: expires and add_header.

use super::*;

pub(super) fn expires(args: &[String]) -> Result<Template, String> {
    let (value, t) = (args.join(" "), Template::parse(&args.join(" "))?);
    let literal = t.0.iter().all(|p| matches!(p, crate::vars::Part::Text(_)));
    if literal && crate::expires::parse(&value).is_none() { return Err(format!("invalid value \"{value}\"")); }
    Ok(t)
}

pub(super) fn add_header(args: &[String], at: &str) -> Result<(String, Template, bool, Written), String> {
    if let Some(a) = args.get(2).filter(|a| *a != "always") { return Err(format!("invalid parameter \"{a}\"")); }
    let always = args.len() > 2;
    Ok((args[0].clone(), Template::parse(&args[1])?, always, Written { value: args[1].clone(), at: at.to_string() }))
}

impl Builder<'_> {
    pub(super) fn http_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { headers, trailers, browser, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "absolute_redirect" => level.absolute_redirect = flag(d).map_err(at)?,
            "server_tokens" => level.server_tokens = d.args[0] == "build" || flag(d).map_err(|_| at(format!("invalid value \"{}\" in \"server_tokens\" directive, it must be \"on\", \"off\" or \"build\"", d.args[0])))?,
            "lingering_close" => level.lingering_close = [("off", None), ("on", Some(false)), ("always", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"lingering_close\" directive, it must be \"off\", \"on\" or \"always\"", d.args[0])))?.1,
            "lingering_time" => level.lingering_time = millis(&d.args[0]).map_err(at)?,
            "lingering_timeout" => level.lingering_timeout = millis(&d.args[0]).map_err(at)?,
            "keepalive_min_timeout" => level.keepalive_min_timeout = millis(&d.args[0]).map_err(at)?,
            "msie_padding" => level.msie_padding = flag(d).map_err(at)?,
            "server_name_in_redirect" => level.server_name_in_redirect = flag(d).map_err(at)?,
            "port_in_redirect" => level.port_in_redirect = flag(d).map_err(at)?,
            "add_header" => headers.get_or_insert_default().push(add_header(&d.args, &d.at).map_err(at)?),
            "add_trailer" => trailers.get_or_insert_default().push(add_header(&d.args, &d.at).map_err(at)?),
            "add_header_inherit" | "add_trailer_inherit" => {
                const VALUES: [(&str, Inherit); 3] = [("on", Inherit::On), ("off", Inherit::Off), ("merge", Inherit::Merge)];
                let value = VALUES.iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"{}\" directive, it must be \"on\", \"off\" or \"merge\"", d.args[0], d.name)))?.1;
                level.add_inherit[usize::from(d.name == "add_trailer_inherit")] = value;
            }
            "client_max_body_size" => level.max_body = Some(offset(&d.args[0]).map_err(at)?).filter(|&n| n > 0).unwrap_or(u64::MAX),
            // connection_pool_size is only checked: it sizes nginx's memory pool of a
            // connection, which twinx has none of. The number of large_client_header_buffers
            // as ngx_atoi reads it: digits only, no sign.
            "large_client_header_buffers" | "connection_pool_size" | "client_header_buffer_size" => {
                let number = d.args.len() == 1 || atoi(&d.args[0]) && d.args[0].parse::<u64>().is_ok_and(|n| n > 0);
                let bytes = size(d.args.last().unwrap()).ok().filter(|_| number);
                let bytes = bytes.ok_or_else(|| at(format!("\"{}\" directive invalid value", d.name)))?;
                let bytes = pool_size(&d.name, bytes).map_err(at)? as usize;
                match d.name.as_str() {
                    "large_client_header_buffers" => level.large_header_buffers = (d.args[0].parse().unwrap_or(0), bytes),
                    "client_header_buffer_size" => level.header_buffer = bytes,
                    _ => {}
                }
            }
            "max_headers" => level.max_headers = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "ignore_invalid_headers" => level.ignore_invalid_headers = flag(d).map_err(at)?,
            "underscores_in_headers" => level.underscores_in_headers = flag(d).map_err(at)?,
            "merge_slashes" => level.merge_slashes = flag(d).map_err(at)?,
            "chunked_transfer_encoding" => level.chunked = flag(d).map_err(at)?,
            "client_body_buffer_size" => level.body_buffer = size(&d.args[0]).map_err(at)?,
            "max_ranges" => level.max_ranges = Some(d.args[0].parse().map_err(|_| at("invalid number".into()))?),
            "client_body_in_file_only" => {
                let value = ["off", "on", "clean"].iter().position(|v| v.eq_ignore_ascii_case(&d.args[0])).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))?;
                (level.body_in_file_only, level.body_clean) = (value > 0, value == 2);
            }
            "resolver" => level.resolver = Some(Arc::new(Resolver::parse(&d.args, &d.at).map_err(at)?)),
            "resolver_timeout" => level.resolver_timeout = seconds(&d.args[0]).map_err(at)?,
            "send_timeout" => level.send_timeout = seconds(&d.args[0]).map_err(at)?,
            "disable_symlinks" => {
                const VALUES: [(&str, u8); 3] = [("off", crate::symlinks::OFF), ("on", crate::symlinks::ON), ("if_not_owner", crate::symlinks::IF_NOT_OWNER)];
                let mut set = (None, None);
                for a in &d.args {
                    match (a.strip_prefix("from="), VALUES.iter().find(|v| v.0 == a)) {
                        (Some(f), _) if set.1.is_none() => set.1 = Some(Template::parse(f).map_err(at)?),
                        (None, Some(v)) if set.0.is_none() => set.0 = Some(v.1),
                        _ => return Err(at(format!("invalid parameter \"{a}\""))),
                    }
                }
                let Some(mode) = set.0 else { return Err(at("\"off\", \"on\" or \"if_not_owner\" parameter expected".into())) };
                if mode == crate::symlinks::OFF && set.1.is_some() { return Err(at("\"from=\" cannot be used with \"off\" parameter".into())) }
                level.disable_symlinks = (mode, set.1);
            }
            "keepalive_requests" => level.keepalive_requests = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "keepalive_timeout" | "keepalive_time" => {
                let secs = d.args.iter().map(|a| crate::expires::parse_time(a).filter(|s| *s >= 0)).collect::<Option<Vec<_>>>();
                let secs = secs.ok_or_else(|| at(format!("\"{}\" directive invalid value", d.name)))?;
                let time = Duration::from_secs(secs[0] as u64);
                if d.name == "keepalive_time" { level.keepalive_time = time } else { level.keepalive_timeout = time }
                if let Some(&header) = secs.get(1) { level.keepalive_header = Some(header as u64); }
            }
            "keepalive_disable" => {
                let unknown = d.args.iter().find(|a| !["none", "msie6", "safari"].contains(&a.as_str()));
                if let Some(a) = unknown { return Err(at(format!("invalid value \"{a}\""))); }
                (level.keepalive_disable_msie6, level.keepalive_disable_safari) = (d.args.iter().any(|a| a == "msie6"), d.args.iter().any(|a| a == "safari"));
            }
            "etag" => level.etag = flag(d).map_err(at)?,
            // A connection closed for a timeout or `return 444` is reset, not closed with a FIN.
            "reset_timedout_connection" => level.reset_timedout_connection = flag(d).map_err(at)?,
            // Only checked: they tune how nginx reads or writes files, not what a client gets.
            // open_file_cache_events needs kqueue's vnode events, which Linux has not, so
            // nginx itself never uses it there.
            "aio_write" | "open_file_cache_events" => { flag(d).map_err(at)?; }
            // Only checked: nginx reads a body into one buffer to spare a copy; $request_body
            // and what is passed upstream are the same without it.
            "client_body_in_single_buffer" => { flag(d).map_err(at)?; }
            "directio" if d.args[0] == "off" => level.directio = None,
            "directio" => level.directio = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "directio_alignment" => level.directio_alignment = offset(&d.args[0]).map_err(|_| invalid())?,
            // request_pool_size is only checked: it sizes nginx's memory pool of a request,
            // which twinx has none of.
            "read_ahead" | "request_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
            "send_lowat" => {
                size(&d.args[0]).map_err(|_| invalid())?;
                self.obsolete.push(format!("\"send_lowat\" is not supported, ignored in {}", d.at));
            }
            // nginx compiles a pool name with variables as a complex value and looks the pool
            // up at run time, so only the variables are checked at load.
            "aio" => match d.args[0].as_str() {
                "on" | "off" | "threads" | "threads=default" => {}
                a if a.starts_with("threads=") && a[8..].contains('$') => { Template::parse(&a[8..]).map_err(at)?; }
                a if a.starts_with("threads=") && self.thread_pools.iter().any(|p| *p == a[8..]) => {}
                a if a.starts_with("threads=") => return Err(at(format!("unknown thread pool \"{}\"", &a[8..]))),
                _ => return Err(invalid()),
            },
            "sendfile" => level.sendfile = flag(d).map_err(at)?,
            "sendfile_max_chunk" => level.sendfile_max_chunk = size(&d.args[0]).map_err(|_| invalid())?,
            "tcp_nopush" => level.tcp_nopush = flag(d).map_err(at)?,
            "postpone_output" => level.postpone_output = size(&d.args[0]).map_err(|_| invalid())?,
            "tcp_nodelay" => level.tcp_nodelay = flag(d).map_err(at)?,
            "post_action" => level.post_action = Some(d.args[0].clone()).filter(|a| a != "off"),
            "expires" => level.expires = Some(expires(&d.args).map_err(at)?),
            "limit_rate" => level.limit_rate = size_value(&d.args[0]).map_err(at)?,
            "limit_rate_after" => level.limit_rate_after = size_value(&d.args[0]).map_err(at)?,
            "early_hints" => level.early_hints = d.args.iter().map(|a| Template::parse(a)).collect::<Result<_, _>>().map_err(at)?,
            "autoindex" => level.autoindex = flag(d).map_err(at)?,
            "stub_status" => level.stub_status = true,
            "empty_gif" => level.empty_gif = true,
            "random_index" => level.random_index = flag(d).map_err(at)?,
            "slice" => level.slice = size(&d.args[0]).map_err(at)?,
            "userid" | "userid_service" | "userid_name" | "userid_domain" | "userid_path" | "userid_expires" | "userid_flags" | "userid_p3p" | "userid_mark" => Arc::make_mut(&mut level.userid).directive(&d.name, &d.args).map_err(at)?,
            "valid_referers" => level.referers = Some(std::sync::Arc::new(crate::referer::Referers::parse(&d.args).map_err(at)?)),
            // Plain numbers, checked with the http block and used for the referer hash.
            "referer_hash_max_size" | "referer_hash_bucket_size" => {}
            "msie_refresh" => level.msie_refresh = flag(d).map_err(at)?,
            "subrequest_output_buffer_size" => level.subrequest_output_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "autoindex_format" => level.autoindex_format = crate::autoindex::Format::parse(&d.args[0]).map_err(at)?,
            "autoindex_exact_size" => level.autoindex_exact_size = flag(d).map_err(at)?,
            "autoindex_localtime" => level.autoindex_localtime = flag(d).map_err(at)?,
            "modern_browser" | "ancient_browser" | "modern_browser_value" | "ancient_browser_value" => browser.get_or_insert_default().directive(&d.name, &d.args).map_err(at)?,
            // Only checked: the buffers nginx reads a file into when it does not use
            // sendfile; the bytes are the same. As ngx_conf_set_bufs_slot reads it.
            "output_buffers" => { d.args[0].parse::<u64>().ok().filter(|&n| n > 0 && atoi(&d.args[0])).zip(size(&d.args[1]).ok().filter(|&n| n > 0)).ok_or_else(invalid)?; }
            "client_header_timeout" => level.client_header_timeout = seconds(&d.args[0]).map_err(at)?,
            "client_body_timeout" => level.client_body_timeout = seconds(&d.args[0]).map_err(at)?,
            "if_modified_since" => level.if_modified_since = [("off", None), ("exact", Some(false)), ("before", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"if_modified_since\" directive, it must be \"off\", \"exact\" or \"before\"", d.args[0])))?.1,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
