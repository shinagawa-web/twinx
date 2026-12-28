use super::*;

pub const HTTP_DIRECTIVES: &[Spec] = &[
    ("resolver", SSM | SUPS, 1, usize::MAX, false),
    ("resolver_timeout", SSM | SUPS, 1, 1, false),
    ("tcp_nodelay", SSM, 1, 1, false),
    ("resolver", MSM, 1, usize::MAX, false),
    ("resolver_timeout", MSM, 1, 1, false),
    ("keepalive_requests", UPS, 1, 1, false),
    ("keepalive_time", UPS, 1, 1, false),
    ("keepalive_timeout", UPS, 1, 1, false),
    ("client_header_buffer_size", HTTP | SRV, 1, 1, false),
    ("large_client_header_buffers", HTTP | SRV, 2, 2, false),
    ("connection_pool_size", HTTP | SRV, 1, 1, false),
    ("max_headers", HTTP | SRV, 1, 1, false),
    ("ignore_invalid_headers", HTTP | SRV, 1, 1, false),
    ("underscores_in_headers", HTTP | SRV, 1, 1, false),
    ("merge_slashes", HTTP | SRV, 1, 1, false),
    ("client_body_buffer_size", HSL, 1, 1, false),
    ("client_body_in_file_only", HSL, 1, 1, false),
    ("client_body_in_single_buffer", HSL, 1, 1, false),
    ("client_max_body_size", HSL, 1, 1, false),
    ("add_header", HSL | LIF, 2, 3, false),
    ("add_trailer", HSL | LIF, 2, 3, false),
    ("add_header_inherit", HSL | LIF, 1, 1, false),
    ("add_trailer_inherit", HSL | LIF, 1, 1, false),
    ("chunked_transfer_encoding", HSL, 1, 1, false),
    ("keepalive_requests", HSL, 1, 1, false),
    ("keepalive_timeout", HSL, 1, 2, false),
    ("lingering_close", HSL, 1, 1, false),
    ("lingering_time", HSL, 1, 1, false),
    ("lingering_timeout", HSL, 1, 1, false),
    ("keepalive_min_timeout", HSL, 1, 1, false),
    ("msie_padding", HSL, 1, 1, false),
    ("keepalive_time", HSL, 1, 1, false),
    ("keepalive_disable", HSL, 1, usize::MAX, false),
    ("early_hints", HSL, 1, usize::MAX, false),
    ("expires", HSL | LIF, 1, 2, false),
    ("post_action", HSL | LIF, 1, 1, false),
    ("absolute_redirect", HSL, 1, 1, false),
    ("ssl", HTTP | SRV, 1, 1, false),
    ("server_tokens", HSL, 1, 1, false),
    ("server_name_in_redirect", HSL, 1, 1, false),
    ("port_in_redirect", HSL, 1, 1, false),
    ("disable_symlinks", HSL, 1, 2, false),
    ("send_timeout", HSL, 1, 1, false),
    ("max_ranges", HSL, 1, 1, false),
    ("resolver", HSL | UPS, 1, usize::MAX, false),
    ("resolver_timeout", HSL | UPS, 1, 1, false),
    ("sendfile", HSL | LIF, 1, 1, false),
    ("sendfile_max_chunk", HSL, 1, 1, false),
    ("tcp_nopush", HSL, 1, 1, false),
    ("postpone_output", HSL, 1, 1, false),
    ("tcp_nodelay", HSL, 1, 1, false),
    ("etag", HSL, 1, 1, false),
    ("reset_timedout_connection", HSL, 1, 1, false),
    ("aio", HSL, 1, 1, false),
    ("aio_write", HSL, 1, 1, false),
    ("directio", HSL, 1, 1, false),
    ("directio_alignment", HSL, 1, 1, false),
    ("read_ahead", HSL, 1, 1, false),
    ("open_file_cache_events", HSL, 1, 1, false),
    ("send_lowat", HSL, 1, 1, false),
    ("request_pool_size", HTTP | SRV, 1, 1, false),
    ("limit_rate", HSL | LIF, 1, 1, false),
    ("limit_rate_after", HSL | LIF, 1, 1, false),
    ("if_modified_since", HSL, 1, 1, false),
    ("autoindex", HSL, 1, 1, false),
    ("stub_status", SRV | LOC, 0, 1, false),
    ("empty_gif", LOC, 0, 0, false),
    ("random_index", LOC, 1, 1, false),
    ("slice", HSL, 1, 1, false),
    ("valid_referers", SRV | LOC, 1, usize::MAX, false),
    ("userid", HSL, 1, 1, false),
    ("userid_service", HSL, 1, 1, false),
    ("userid_name", HSL, 1, 1, false),
    ("userid_domain", HSL, 1, 1, false),
    ("userid_path", HSL, 1, 1, false),
    ("userid_expires", HSL, 1, 1, false),
    ("userid_flags", HSL, 1, 3, false),
    ("userid_p3p", HSL, 1, 1, false),
    ("userid_mark", HSL, 1, 1, false),
    ("referer_hash_max_size", SRV | LOC, 1, 1, false),
    ("referer_hash_bucket_size", SRV | LOC, 1, 1, false),
    ("msie_refresh", HSL, 1, 1, false),
    ("subrequest_output_buffer_size", HSL, 1, 1, false),
    ("autoindex_format", HSL, 1, 1, false),
    ("autoindex_exact_size", HSL, 1, 1, false),
    ("autoindex_localtime", HSL, 1, 1, false),
    ("modern_browser", HSL, 1, 2, false),
    ("ancient_browser", HSL, 1, usize::MAX, false),
    ("modern_browser_value", HSL, 1, 1, false),
    ("ancient_browser_value", HSL, 1, 1, false),
    ("output_buffers", HSL, 2, 2, false),
    ("client_header_timeout", HTTP | SRV, 1, 1, false),
    ("client_body_timeout", HSL, 1, 1, false),
];

#[allow(dead_code)]
pub const HTTP_NOTES: &[(&str, &str, &str)] = &[
    (
        "validated",
        "connection_pool_size",
        "only sizes the memory pool nginx gives each connection; no answer changes. twinx checks the size as nginx does: no less than 112 and a multiple of 16, and no greater than the `large_client_header_buffers` size of each server.",
    ),
    (
        "validated",
        "client_body_in_single_buffer",
        "only makes nginx copy the part of a body read with the header into the buffer of the rest; a body goes to a temporary file at the same size either way, so `$request_body` and the answers are the same. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "aio",
        "only makes nginx read files asynchronously or in a thread pool; no answer changes. twinx checks the value as nginx does: `on`, `off`, `threads`, or `threads=` and a pool that `thread_pool` defines or `default`, or a pool name with variables (`threads=$pool`), whose variables are checked and whose pool is looked up at run time: when a static file is read and no pool has the name worked out, twinx logs `thread pool \"<name>\" not found` at error and closes the connection without an answer, or with `sendfile on` after the response header and before the body, as nginx does.",
    ),
    (
        "validated",
        "aio_write",
        "only makes nginx write temporary files in a thread pool; no answer changes. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "read_ahead",
        "on Linux nginx only passes it to posix_fadvise(), which nothing outside the kernel sees; no answer changes. twinx checks the size as nginx does.",
    ),
    (
        "validated",
        "open_file_cache_events",
        "only lets nginx watch the files of `open_file_cache` with kqueue vnode events; on Linux epoll has none, so nginx never uses it, and no answer changes. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "request_pool_size",
        "only sizes the memory pool nginx gives each request; no answer changes. twinx checks the size as nginx does: no less than 112 and a multiple of 16.",
    ),
    (
        "validated",
        "output_buffers",
        "only sets the buffers nginx reads a file from disk with; twinx reads in its own pieces, and the response is the same. twinx checks the number and size as nginx does.",
    ),
];

pub fn expires<V>(args: &[String], parse: impl FnOnce(&str) -> Result<crate::template::Template<V>, String>) -> Result<(bool, crate::template::Template<V>), String> {
    let refused = |why: &str| format!("\"expires\" directive {why}");
    let last = args.last().map_or("", String::as_str);
    let modified = args.len() > 1;
    if modified && args[0] != "modified" { return Err(refused("invalid value")); }
    let t = parse(last)?;
    let literal = t.0.iter().all(|p| matches!(p, crate::template::Part::Text(_)));
    if literal { crate::expires::read(last, modified).map_err(refused)?; }
    Ok((modified, t))
}

pub fn disable_symlinks<V>(args: &[String], parse: impl Fn(&str) -> Result<crate::template::Template<V>, String>) -> Result<(u8, Option<crate::template::Template<V>>), String> {
    const VALUES: [(&str, u8); 3] = [("off", crate::symlinks::OFF), ("on", crate::symlinks::ON), ("if_not_owner", crate::symlinks::IF_NOT_OWNER)];
    let (mut mode, mut from) = (None, None);
    for a in args {
        match (a.strip_prefix("from="), VALUES.iter().find(|v| v.0 == a)) {
            (Some(f), _) => from = Some(parse(f)?),
            (None, Some(v)) => mode = Some(v.1),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    let Some(mode) = mode else { return Err("\"disable_symlinks\" must have \"off\", \"on\" or \"if_not_owner\" parameter".into()) };
    if args.len() > 1 && from.is_none() { return Err(format!("duplicate parameters \"{}\"", args.join(" "))) }
    if mode == crate::symlinks::OFF && from.is_some() { return Err("\"from=\" cannot be used with \"off\" parameter".into()) }
    Ok((mode, from))
}

pub fn add_header(names: &crate::vars::Names, args: &[String], at: &str) -> Result<(String, Template, bool, Written), String> {
    if let Some(a) = args.get(2).filter(|a| *a != "always") { return Err(format!("invalid parameter \"{a}\"")); }
    let always = args.len() > 2;
    Ok((args[0].clone(), Template::parse_in(names, &args[1])?, always, Written { value: args[1].clone(), at: at.to_string() }))
}

impl Builder<'_> {
    pub fn deprecated_ssl(&mut self, d: &Directive) -> Result<bool, String> {
        let at = |e: String| crate::units::at(d, e);
        let on = flag(d).map_err(at)?;
        self.obsolete.push(at("the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead".into()));
        match on {
            true if !self.analysis => Err(at("\"ssl on\" is not implemented by twinx, use \"listen ... ssl\"".into())),
            true => { self.note(&d.at, "\"ssl on\" is accepted by nginx; twinx's server does not run it".into()); Ok(true) }
            false => Ok(false),
        }
    }

    pub fn http_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { headers, trailers, browser, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "ssl" => { self.deprecated_ssl(d)?; }
            "absolute_redirect" => level.absolute_redirect = flag(d).map_err(at)?,
            "server_tokens" => level.server_tokens = crate::units::word(&d.args[0], &[("off", false), ("on", true), ("build", true)]).map_err(at)?,
            "lingering_close" => level.lingering_close = crate::units::word(&d.args[0], &[("off", None), ("on", Some(false)), ("always", Some(true))]).map_err(at)?,
            "lingering_time" => level.lingering_time = millis(&d.args[0]).map_err(at)?,
            "lingering_timeout" => level.lingering_timeout = millis(&d.args[0]).map_err(at)?,
            "keepalive_min_timeout" => level.keepalive_min_timeout = millis(&d.args[0]).map_err(at)?,
            "msie_padding" => level.msie_padding = flag(d).map_err(at)?,
            "server_name_in_redirect" => level.server_name_in_redirect = flag(d).map_err(at)?,
            "port_in_redirect" => level.port_in_redirect = flag(d).map_err(at)?,
            "add_header" => headers.get_or_insert_default().push(add_header(&self.names, &d.args, &d.at).map_err(at)?),
            "add_trailer" => trailers.get_or_insert_default().push(add_header(&self.names, &d.args, &d.at).map_err(at)?),
            "add_header_inherit" | "add_trailer_inherit" => {
                const VALUES: [(&str, Inherit); 3] = [("on", Inherit::On), ("off", Inherit::Off), ("merge", Inherit::Merge)];
                let value = crate::units::word(&d.args[0], &VALUES).map_err(at)?;
                level.add_inherit[usize::from(d.name == "add_trailer_inherit")] = value;
            }
            "client_max_body_size" => level.max_body = Some(offset(&d.args[0]).map_err(at)?).filter(|&n| n > 0).unwrap_or(u64::MAX),
            "large_client_header_buffers" | "connection_pool_size" | "client_header_buffer_size" => {
                let bytes = crate::units::header_buffers(d).map_err(at)?;
                match d.name.as_str() {
                    "large_client_header_buffers" => level.large_header_buffers = (d.args[0].parse().unwrap_or(0), bytes),
                    "client_header_buffer_size" => level.header_buffer = bytes,
                    _ => level.connection_pool = bytes,
                }
            }
            "max_headers" => level.max_headers = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "ignore_invalid_headers" => level.ignore_invalid_headers = flag(d).map_err(at)?,
            "underscores_in_headers" => level.underscores_in_headers = flag(d).map_err(at)?,
            "merge_slashes" => level.merge_slashes = flag(d).map_err(at)?,
            "chunked_transfer_encoding" => level.chunked = flag(d).map_err(at)?,
            "client_body_buffer_size" => level.body_buffer = size(&d.args[0]).map_err(at)?,
            "max_ranges" => level.max_ranges = Some(crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?),
            "client_body_in_file_only" => {
                let value = crate::units::word(&d.args[0], &[("off", 0), ("on", 1), ("clean", 2)]).map_err(at)?;
                (level.body_in_file_only, level.body_clean) = (value > 0, value == 2);
            }
            "resolver" => {
                let params = self.resolver_noting(&d.args, &d.at).map_err(at)?;
                let id = std::ptr::from_ref(d) as usize;
                self.resolvers.insert(id, params);
                level.resolver_id = Some(id);
            }
            "resolver_timeout" => level.resolver_timeout = millis(&d.args[0]).map_err(at)?,
            "send_timeout" => level.send_timeout = millis(&d.args[0]).map_err(at)?,
            "disable_symlinks" => level.disable_symlinks = disable_symlinks(&d.args, |s| self.template(s)).map_err(at)?,
            "keepalive_requests" => level.keepalive_requests = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "keepalive_time" => level.keepalive_time = millis(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
            "keepalive_timeout" => {
                let timeout = millis(&d.args[0]).map_err(|_| invalid())?;
                let header = d.args.get(1).map(|a| crate::expires::parse_time(a).filter(|s| *s >= 0).ok_or_else(invalid)).transpose()?;
                level.keepalive_timeout = timeout;
                if let Some(header) = header { level.keepalive_header = Some(header as u64); }
            }
            "keepalive_disable" => {
                let values = bitmask::values(&d.name, &d.args).map_err(at)?;
                (level.keepalive_disable_msie6, level.keepalive_disable_safari) = (values.iter().any(|a| a == "msie6"), values.iter().any(|a| a == "safari"));
            }
            "etag" => level.etag = flag(d).map_err(at)?,
            "reset_timedout_connection" => level.reset_timedout_connection = flag(d).map_err(at)?,
            "aio_write" | "open_file_cache_events" => { flag(d).map_err(at)?; }
            "client_body_in_single_buffer" => { flag(d).map_err(at)?; }
            "directio" if d.args[0] == "off" => level.directio = None,
            "directio" => level.directio = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "directio_alignment" => level.directio_alignment = offset(&d.args[0]).map_err(|_| invalid())?,
            "read_ahead" | "request_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
            "send_lowat" => {
                size(&d.args[0]).map_err(|_| invalid())?;
                self.obsolete.push(format!("\"send_lowat\" is not supported, ignored in {}", d.at));
            }
            "aio" => match d.args[0].as_str() {
                "on" | "off" | "threads" | "threads=default" => level.aio_pool = None,
                a if a.starts_with("threads=") && a[8..].contains('$') => level.aio_pool = Some((self.template(&a[8..]).map_err(at)?, self.thread_pools.clone().into())),
                a if a.starts_with("threads=") && self.thread_pools.iter().any(|p| *p == a[8..]) => level.aio_pool = None,
                a if a.starts_with("threads=") => return Err(at(format!("unknown thread pool \"{}\"", &a[8..]))),
                _ => return Err(invalid()),
            },
            "sendfile" => level.sendfile = flag(d).map_err(at)?,
            "sendfile_max_chunk" => level.sendfile_max_chunk = size(&d.args[0]).map_err(|_| invalid())?,
            "tcp_nopush" => level.tcp_nopush = flag(d).map_err(at)?,
            "postpone_output" => level.postpone_output = size(&d.args[0]).map_err(|_| invalid())?,
            "tcp_nodelay" => level.tcp_nodelay = flag(d).map_err(at)?,
            "post_action" => level.post_action = Some(d.args[0].clone()).filter(|a| a != "off"),
            "expires" => level.expires = Some(expires(&d.args, |s| self.template(s)).map_err(at)?),
            "limit_rate" => level.limit_rate = size_value(&self.names, &d.args[0]).map_err(at)?,
            "limit_rate_after" => level.limit_rate_after = size_value(&self.names, &d.args[0]).map_err(at)?,
            "early_hints" => level.early_hints = d.args.iter().map(|a| self.template(a)).collect::<Result<_, _>>().map_err(at)?,
            "autoindex" => level.autoindex = flag(d).map_err(at)?,
            "stub_status" => (level.stub_status, level.stub_status_at) = (true, d.at.clone()),
            "empty_gif" => (level.empty_gif, level.empty_gif_at) = (true, d.at.clone()),
            "random_index" => level.random_index = flag(d).map_err(at)?,
            "slice" => level.slice = size(&d.args[0]).map_err(at)?,
            "userid" | "userid_service" | "userid_name" | "userid_domain" | "userid_path" | "userid_expires" | "userid_flags" | "userid_p3p" | "userid_mark" => Arc::make_mut(&mut level.userid).directive(&d.name, &d.args).map_err(at)?,
            "valid_referers" => level.referers = Some(std::sync::Arc::new(crate::referer::Referers::parse(&mut self.names, &d.args).map_err(at)?.inside(level.referers.as_deref()))),
            "referer_hash_max_size" | "referer_hash_bucket_size" => {}
            "msie_refresh" => level.msie_refresh = flag(d).map_err(at)?,
            "subrequest_output_buffer_size" => level.subrequest_output_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
            "autoindex_format" => level.autoindex_format = crate::autoindex::Format::parse(&d.args[0]).map_err(at)?,
            "autoindex_exact_size" => level.autoindex_exact_size = flag(d).map_err(at)?,
            "autoindex_localtime" => level.autoindex_localtime = flag(d).map_err(at)?,
            "modern_browser" | "ancient_browser" | "modern_browser_value" | "ancient_browser_value" => browser.get_or_insert_default().directive(&d.name, &d.args).map_err(at)?,
            "output_buffers" => { d.args[0].parse::<u64>().ok().filter(|&n| n > 0 && atoi(&d.args[0])).zip(size(&d.args[1]).ok().filter(|&n| n > 0)).ok_or_else(invalid)?; }
            "client_header_timeout" => level.client_header_timeout = millis(&d.args[0]).map_err(at)?,
            "client_body_timeout" => level.client_body_timeout = millis(&d.args[0]).map_err(at)?,
            "if_modified_since" => level.if_modified_since = crate::units::word(&d.args[0], &[("off", None), ("exact", Some(false)), ("before", Some(true))]).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! http_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub add_header: Vec<(String, Template, bool, Written)>,
    pub add_trailer: Vec<(String, Template, bool, Written)>,
    pub add_inherit: [Inherit; 2],
    pub max_body: u64 = 1 << 20,
    pub max_headers: K::Size = 1000,
    pub header_buffer: K::Size = 1 << 10,
    pub large_header_buffers: (K::Size, K::Size) = (4, 8 << 10),
    pub connection_pool: K::Size = 512,
    pub ignore_invalid_headers: bool = true,
    pub underscores_in_headers: bool,
    pub merge_slashes: bool = true,
    pub body_buffer: u64 = 16 << 10,
    pub body_in_file_only: bool,
    pub body_clean: bool,
    pub expires: Option<(bool, Template)>,
    pub post_action: Option<String>,
    pub absolute_redirect: bool = true,
    pub server_tokens: bool = true,
    pub chunked: bool = true,
    pub server_name_in_redirect: bool,
    pub port_in_redirect: bool = true,
    pub keepalive_requests: u64 = if crate::nginx_version::since("1.19") { 1000 } else { 100 },
    pub keepalive_timeout: Duration = Duration::from_secs(75),
    pub keepalive_header: Option<u64>,
    pub keepalive_time: Duration = Duration::from_secs(3600),
    pub keepalive_disable_msie6: bool = true,
    pub keepalive_disable_safari: bool,
    pub lingering_close: Option<bool> = Some(false),
    pub reset_timedout_connection: bool,
    pub lingering_time: Duration = Duration::from_secs(30),
    pub lingering_timeout: Duration = Duration::from_secs(5),
    pub keepalive_min_timeout: Duration,
    pub msie_padding: bool = true,
    pub disable_symlinks: (u8, Option<Template>),
    pub max_ranges: Option<K::Size>,
    pub etag: bool = true,
    pub resolver: K::Resolver,
    pub resolver_id: Option<usize>,
    pub resolver_timeout: Duration = Duration::from_secs(30),
    pub send_timeout: Duration = Duration::from_secs(60),
    pub sendfile: bool,
    pub sendfile_max_chunk: u64 = if crate::nginx_version::since("1.21") { 2 << 20 } else { 0 },
    pub directio: Option<u64>,
    pub directio_alignment: u64 = 512,
    pub aio_pool: Option<(Template, Arc<[String]>)>,
    pub postpone_output: u64 = 1460,
    pub tcp_nopush: bool,
    pub tcp_nodelay: bool = true,
    pub limit_rate: Template,
    pub limit_rate_after: Template,
    pub early_hints: Vec<Template>,
    pub autoindex: bool,
    pub random_index: bool,
    pub slice: u64,
    pub referers: Option<Arc<crate::referer::Referers>>,
    pub userid: Arc<crate::userid::Userid>,
    pub stub_status: bool,
    pub stub_status_at: String,
    pub empty_gif: bool,
    pub empty_gif_at: String,
    pub msie_refresh: bool,
    pub subrequest_output_buffer_size: K::Size = 4 << 10,
    pub autoindex_format: crate::autoindex::Format,
    pub autoindex_exact_size: bool = true,
    pub autoindex_localtime: bool,
    pub browser: Option<Arc<crate::browser::Browser>>,
    pub client_header_timeout: Duration = Duration::from_secs(60),
    pub client_body_timeout: Duration = Duration::from_secs(60),
    pub if_modified_since: Option<bool> = Some(false),
} } }
