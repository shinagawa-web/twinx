//! The backends module: the free functions that read the fastcgi, grpc, uwsgi, scgi and memcached directives.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const BACKENDS_DIRECTIVES: &[Spec] = &[
    ("proxy_send_lowat", HSL, 1, 1, false),
    ("fastcgi_pass", LOC | LIF, 1, 1, false),
    ("memcached_pass", LOC | LIF, 1, 1, false),
    ("memcached_gzip_flag", HSL, 1, 1, false),
    ("memcached_next_upstream", HSL, 1, usize::MAX, false),
    ("memcached_bind", HSL, 1, 2, false),
    ("memcached_socket_keepalive", HSL, 1, 1, false),
    ("memcached_buffer_size", HSL, 1, 1, false),
    ("memcached_connect_timeout", HSL, 1, 1, false),
    ("memcached_send_timeout", HSL, 1, 1, false),
    ("memcached_read_timeout", HSL, 1, 1, false),
    ("memcached_next_upstream_tries", HSL, 1, 1, false),
    ("memcached_next_upstream_timeout", HSL, 1, 1, false),
    ("fastcgi_pass_request_body", HSL, 1, 1, false),
    ("fastcgi_pass_request_headers", HSL, 1, 1, false),
    ("fastcgi_ignore_client_abort", HSL, 1, 1, false),
    ("fastcgi_hide_header", HSL, 1, 1, false),
    ("fastcgi_pass_header", HSL, 1, 1, false),
    ("fastcgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("fastcgi_keep_conn", HSL, 1, 1, false),
    ("fastcgi_request_buffering", HSL, 1, 1, false),
    ("fastcgi_intercept_errors", HSL, 1, 1, false),
    ("fastcgi_next_upstream", HSL, 1, usize::MAX, false),
    ("fastcgi_param", HSL, 2, 3, false),
    ("fastcgi_catch_stderr", HSL, 1, 1, false),
    ("fastcgi_split_path_info", HSL, 1, 1, false),
    ("fastcgi_index", HSL, 1, 1, false),
    ("fastcgi_read_timeout", HSL, 1, 1, false),
    ("fastcgi_buffer_size", HSL, 1, 1, false),
    ("fastcgi_buffers", HSL, 2, 2, false),
    ("fastcgi_busy_buffers_size", HSL, 1, 1, false),
    ("fastcgi_limit_rate", HSL, 1, 1, false),
    ("scgi_buffer_size", HSL, 1, 1, false),
    ("scgi_buffers", HSL, 2, 2, false),
    ("scgi_busy_buffers_size", HSL, 1, 1, false),
    ("scgi_limit_rate", HSL, 1, 1, false),
    ("uwsgi_buffer_size", HSL, 1, 1, false),
    ("uwsgi_buffers", HSL, 2, 2, false),
    ("uwsgi_busy_buffers_size", HSL, 1, 1, false),
    ("uwsgi_limit_rate", HSL, 1, 1, false),
    ("uwsgi_buffering", HSL, 1, 1, false),
    ("uwsgi_request_buffering", HSL, 1, 1, false),
    ("fastcgi_bind", HSL, 1, 2, false),
    ("fastcgi_next_upstream_tries", HSL, 1, 1, false),
    ("fastcgi_next_upstream_timeout", HSL, 1, 1, false),
    ("fastcgi_send_timeout", HSL, 1, 1, false),
    ("fastcgi_connect_timeout", HSL, 1, 1, false),
    ("fastcgi_send_lowat", HSL, 1, 1, false),
    ("fastcgi_socket_keepalive", HSL, 1, 1, false),
    ("proxy_ignore_headers", HSL, 1, usize::MAX, false),
    ("fastcgi_buffering", HSL, 1, 1, false),
    ("fastcgi_force_ranges", HSL, 1, 1, false),
    ("grpc_pass", LOC | LIF, 1, 1, false),
    ("grpc_set_header", HSL, 2, 2, false),
    ("grpc_buffer_size", HSL, 1, 1, false),
    ("grpc_connect_timeout", HSL, 1, 1, false),
    ("grpc_read_timeout", HSL, 1, 1, false),
    ("grpc_send_timeout", HSL, 1, 1, false),
    ("grpc_next_upstream", HSL, 1, usize::MAX, false),
    ("grpc_next_upstream_tries", HSL, 1, 1, false),
    ("grpc_next_upstream_timeout", HSL, 1, 1, false),
    ("grpc_intercept_errors", HSL, 1, 1, false),
    ("grpc_hide_header", HSL, 1, 1, false),
    ("grpc_pass_header", HSL, 1, 1, false),
    ("grpc_ignore_headers", HSL, 1, usize::MAX, false),
    ("grpc_bind", HSL, 1, 2, false),
    ("grpc_socket_keepalive", HSL, 1, 1, false),
    ("scgi_pass", LOC | LIF, 1, 1, false),
    ("scgi_param", HSL, 2, 3, false),
    ("scgi_pass_request_headers", HSL, 1, 1, false),
    ("scgi_pass_request_body", HSL, 1, 1, false),
    ("scgi_buffering", HSL, 1, 1, false),
    ("scgi_request_buffering", HSL, 1, 1, false),
    ("scgi_bind", HSL, 1, 2, false),
    ("scgi_socket_keepalive", HSL, 1, 1, false),
    ("scgi_connect_timeout", HSL, 1, 1, false),
    ("scgi_read_timeout", HSL, 1, 1, false),
    ("scgi_send_timeout", HSL, 1, 1, false),
    ("scgi_next_upstream", HSL, 1, usize::MAX, false),
    ("scgi_next_upstream_tries", HSL, 1, 1, false),
    ("scgi_next_upstream_timeout", HSL, 1, 1, false),
    ("uwsgi_bind", HSL, 1, 2, false),
    ("uwsgi_socket_keepalive", HSL, 1, 1, false),
    ("uwsgi_connect_timeout", HSL, 1, 1, false),
    ("uwsgi_read_timeout", HSL, 1, 1, false),
    ("uwsgi_send_timeout", HSL, 1, 1, false),
    ("uwsgi_next_upstream", HSL, 1, usize::MAX, false),
    ("uwsgi_next_upstream_tries", HSL, 1, 1, false),
    ("uwsgi_next_upstream_timeout", HSL, 1, 1, false),
    ("scgi_hide_header", HSL, 1, 1, false),
    ("scgi_pass_header", HSL, 1, 1, false),
    ("scgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("scgi_intercept_errors", HSL, 1, 1, false),
    ("scgi_force_ranges", HSL, 1, 1, false),
    ("scgi_ignore_client_abort", HSL, 1, 1, false),
    ("uwsgi_hide_header", HSL, 1, 1, false),
    ("uwsgi_pass_header", HSL, 1, 1, false),
    ("uwsgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("uwsgi_intercept_errors", HSL, 1, 1, false),
    ("uwsgi_force_ranges", HSL, 1, 1, false),
    ("uwsgi_ignore_client_abort", HSL, 1, 1, false),
    ("uwsgi_string", HSL, 1, 1, false),
    ("uwsgi_pass", LOC | LIF, 1, 1, false),
    ("uwsgi_param", HSL, 2, 3, false),
    ("uwsgi_pass_request_headers", HSL, 1, 1, false),
    ("uwsgi_pass_request_body", HSL, 1, 1, false),
    ("uwsgi_modifier1", HSL, 1, 1, false),
    ("uwsgi_modifier2", HSL, 1, 1, false),
];

// The fields of `Level` that this module's directives set, with nginx's defaults (see `level!` in mod.rs).
macro_rules! backends_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub fastcgi: Option<Arc<Proxy>>,
    pub memcached: Option<Arc<Proxy>>,
    pub memcached_gzip_flag: u32,
    pub memcached_next_upstream: Vec<String> = vec!["error".into(), "timeout".into()],
    pub memcached_bind: Option<(Template, bool)>,
    pub memcached_socket_keepalive: bool,
    pub memcached_buffer_size: usize = 4 << 10,
    pub memcached_timeouts: [Duration; 3] = [Duration::from_secs(60); 3],
    pub memcached_next_upstream_tries: usize,
    pub memcached_next_upstream_timeout: Duration,
    pub fastcgi_pass_request_body: bool = true,
    pub fastcgi_pass_request_headers: bool = true,
    pub fastcgi_ignore_client_abort: bool,
    pub fastcgi_hide_header: Vec<String>,
    pub fastcgi_pass_header: Vec<String>,
    pub fastcgi_ignore_headers: Vec<String>,
    pub fastcgi_keep_conn: bool,
    pub fastcgi_request_buffering: bool = true,
    pub fastcgi_intercept_errors: bool,
    pub fastcgi_next_upstream: Vec<String> = vec!["error".into(), "timeout".into()],
    pub fastcgi_param: Vec<(String, Template, bool)>,
    pub fastcgi_catch_stderr: Vec<String>,
    pub fastcgi_split_path_info: Option<regex::Regex>,
    pub fastcgi_index: Option<String>,
    pub fastcgi_read_timeout: Duration = Duration::from_secs(60),
    pub fastcgi_buffer_size: usize = 4 << 10,
    pub fastcgi_buffers: (usize, usize) = (8, 4 << 10),
    pub fastcgi_busy_buffers_size: Option<usize>,
    pub fastcgi_limit_rate: Template,
    pub scgi_buffer_size: usize = 4 << 10,
    pub scgi_buffers: (usize, usize) = (8, 4 << 10),
    pub scgi_busy_buffers_size: Option<usize>,
    pub scgi_limit_rate: Template,
    pub uwsgi_buffer_size: usize = 4 << 10,
    pub uwsgi_buffers: (usize, usize) = (8, 4 << 10),
    pub uwsgi_busy_buffers_size: Option<usize>,
    pub uwsgi_limit_rate: Template,
    pub uwsgi_buffering: bool = true,
    pub uwsgi_request_buffering: bool = true,
    pub fastcgi_bind: Option<(Template, bool)>,
    pub fastcgi_next_upstream_tries: usize,
    pub fastcgi_next_upstream_timeout: Duration,
    pub fastcgi_send_timeout: Duration = Duration::from_secs(60),
    pub fastcgi_connect_timeout: Duration = Duration::from_secs(60),
    pub fastcgi_socket_keepalive: bool,
    pub proxy_ignore_headers: Vec<String>,
    pub fastcgi_buffering: bool = true,
    pub fastcgi_force_ranges: bool,
    pub grpc: bool,
    pub grpc_set_header: Vec<(String, Template, Written)>,
    pub grpc_buffer_size: usize = 4 << 10,
    pub grpc_timeouts: [Duration; 3] = [Duration::from_secs(60); 3],
    pub grpc_next_upstream: (Vec<String>, usize, Duration) = (vec!["error".into(), "timeout".into()], 0, Duration::ZERO),
    pub grpc_intercept_errors: bool,
    pub grpc_hide_header: Vec<String>,
    pub grpc_pass_header: Vec<String>,
    pub grpc_ignore_headers: Vec<String>,
    pub grpc_bind: Option<(Template, bool)>,
    pub grpc_socket_keepalive: bool,
    pub uwsgi: bool,
    pub scgi: bool,
    pub scgi_param: Vec<(String, Template, bool)>,
    pub scgi_pass_request_headers: bool = true,
    pub scgi_pass_request_body: bool = true,
    pub scgi_buffering: bool = true,
    pub scgi_request_buffering: bool = true,
    pub scgi_bind: Option<(Template, bool)>,
    pub scgi_socket_keepalive: bool,
    pub scgi_timeouts: [Duration; 3] = [Duration::from_secs(60); 3],
    pub scgi_next_upstream: (Vec<String>, usize, Duration) = (vec!["error".into(), "timeout".into()], 0, Duration::ZERO),
    pub uwsgi_bind: Option<(Template, bool)>,
    pub uwsgi_socket_keepalive: bool,
    pub uwsgi_timeouts: [Duration; 3] = [Duration::from_secs(60); 3],
    pub uwsgi_next_upstream: (Vec<String>, usize, Duration) = (vec!["error".into(), "timeout".into()], 0, Duration::ZERO),
    pub scgi_hide_header: Vec<String>,
    pub scgi_pass_header: Vec<String>,
    pub scgi_ignore_headers: Vec<String>,
    pub scgi_intercept_errors: bool,
    pub scgi_force_ranges: bool,
    pub scgi_ignore_client_abort: bool,
    pub uwsgi_hide_header: Vec<String>,
    pub uwsgi_pass_header: Vec<String>,
    pub uwsgi_ignore_headers: Vec<String>,
    pub uwsgi_intercept_errors: bool,
    pub uwsgi_force_ranges: bool,
    pub uwsgi_ignore_client_abort: bool,
    pub uwsgi_string: Option<String>,
    pub uwsgi_param: Vec<(String, Template, bool)>,
    pub uwsgi_pass_request_headers: bool = true,
    pub uwsgi_pass_request_body: bool = true,
    pub uwsgi_modifier: [u8; 2],
} } }

/// Finds the FastCGI traps at each level with its own `fastcgi_pass`, from the directives
/// analysis kept: no `fastcgi_param SCRIPT_FILENAME` applies there (the stock `fastcgi_params`
/// file has none, unlike `fastcgi.conf`), so PHP-FPM finds no script; or a regex location for
/// `.php` passes the request on without checking that the script exists (`try_files`, or an
/// `if` with `-f` or `-e`), so with `cgi.fix_pathinfo` a request such as `/uploads/x.jpg/a.php`
/// runs `x.jpg` as PHP. Whether SCRIPT_FILENAME is passed is only noted as not known when an
/// include was not read, since it may have set it.
pub(super) fn fastcgi_traps(block: &[Directive]) -> Vec<(String, String)> {
    fn kept(block: &[Directive], name: &str) -> Vec<Skipped> {
        SKIPPED.with_borrow(|t| t.get(&(block.as_ptr() as usize)).map(|k| k.iter().filter(|s| s.name == name).cloned().collect()).unwrap_or_default())
    }
    fn checks(d: &Directive) -> bool {
        d.name == "try_files" || d.name == "if" && d.args.iter().any(|a| matches!(a.trim_start_matches('('), "-f" | "!-f" | "-e" | "!-e"))
    }
    fn walk(block: &[Directive], params: &[Skipped], php: Option<&Directive>, unread: bool, out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location" | "if")) {
            let inner = d.block.as_deref().unwrap_or_default();
            let own = kept(inner, "fastcgi_param");
            let params = if own.is_empty() { params } else { &own };
            let regex = d.name == "location" && matches!(d.args.first().map(String::as_str), Some("~" | "~*"))
                && d.args.get(1).is_some_and(|r| r.to_ascii_lowercase().contains("\\.php"));
            let php = if regex && !inner.iter().any(checks) { Some(d) } else if d.name == "if" { php } else { None };
            if let Some(pass) = kept(inner, "fastcgi_pass").first() {
                let at = format!("{}:{}", pass.file, pass.line);
                if params.iter().any(|p| p.args.first().is_some_and(|n| n == "SCRIPT_FILENAME")) {
                } else if unread {
                    crate::config::note(&at, "whether \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\" is not known: an include was not read".into());
                } else {
                    out.push((at.clone(), "no \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\": PHP-FPM gets no script to run (the stock \"fastcgi_params\" has none, \"fastcgi.conf\" has it)".into()));
                }
                if let Some(l) = php {
                    out.push((at, format!("location \"{}\" of {} passes to FastCGI without checking that the script exists, as \"try_files $uri =404\" does: with cgi.fix_pathinfo, \"/uploads/x.jpg/a.php\" runs \"/uploads/x.jpg\" as PHP", l.args.join(" "), l.at)));
                }
            }
            walk(inner, params, php, unread, out);
        }
    }
    let mut out = Vec::new();
    walk(block, &kept(block, "fastcgi_param"), None, crate::config::unread_includes(), &mut out);
    out
}

impl Builder<'_> {
    /// Reads the fastcgi, grpc, uwsgi, scgi and memcached directives of an http level; false when `d` is not one of them.
    pub(super) fn backends_directive(&mut self, block: &[Directive], _i: usize, d: &Directive, ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { grpc_headers, uwsgi_params, scgi_params, fastcgi_params, catch_stderr, fastcgi_hidden, fastcgi_passed, grpc_hidden, grpc_passed, scgi_hidden, scgi_passed, uwsgi_hidden, uwsgi_passed, own_proxy, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "grpc_pass" => {
                let a = &d.args[0];
                let url = match (a.strip_prefix("grpc://"), a.strip_prefix("grpcs://")) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
                let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                if proxy.url.is_some() { (proxy.url, proxy.grpc) = (Some(Template::parse(a).map_err(at)?), true); }
                if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                (level.proxy, *own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, true, false, false);
            }
            "uwsgi_pass" => {
                let a = &d.args[0];
                let url = match (a.strip_prefix("uwsgi://"), a.strip_prefix("suwsgi://")) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
                let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                if proxy.url.is_some() { proxy.url = Some(Template::parse(&url).map_err(at)?); }
                if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                (level.proxy, *own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, false, true, false);
            }
            "scgi_pass" => {
                let a = &d.args[0];
                let url = format!("http://{a}");
                let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                if proxy.url.is_some() { proxy.url = Some(Template::parse(&url).map_err(at)?); }
                if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                (level.proxy, *own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, false, false, true);
            }
            "scgi_param" => {
                if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                scgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
            }
            "scgi_pass_request_headers" => level.scgi_pass_request_headers = flag(d).map_err(at)?,
            "scgi_pass_request_body" => level.scgi_pass_request_body = flag(d).map_err(at)?,
            "scgi_buffering" => level.scgi_buffering = flag(d).map_err(at)?,
            "scgi_request_buffering" => level.scgi_request_buffering = flag(d).map_err(at)?,
            "uwsgi_param" => {
                if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                uwsgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
            }
            "uwsgi_pass_request_headers" => level.uwsgi_pass_request_headers = flag(d).map_err(at)?,
            "uwsgi_pass_request_body" => level.uwsgi_pass_request_body = flag(d).map_err(at)?,
            "uwsgi_modifier1" | "uwsgi_modifier2" => level.uwsgi_modifier[usize::from(d.name == "uwsgi_modifier2")] = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
            "uwsgi_buffering" => level.uwsgi_buffering = flag(d).map_err(at)?,
            "uwsgi_request_buffering" => level.uwsgi_request_buffering = flag(d).map_err(at)?,
            "fastcgi_ignore_client_abort" => level.fastcgi_ignore_client_abort = flag(d).map_err(at)?,
            "fastcgi_bind" => level.fastcgi_bind = proxy_bind(&d.args).map_err(at)?,
            "grpc_bind" => level.grpc_bind = proxy_bind(&d.args).map_err(at)?,
            "fastcgi_next_upstream_tries" => level.fastcgi_next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "fastcgi_next_upstream_timeout" => level.fastcgi_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
            "fastcgi_send_timeout" => level.fastcgi_send_timeout = millis(&d.args[0]).map_err(at)?,
            "fastcgi_connect_timeout" => level.fastcgi_connect_timeout = millis(&d.args[0]).map_err(at)?,
            "fastcgi_socket_keepalive" => level.fastcgi_socket_keepalive = flag(d).map_err(at)?,
            "grpc_socket_keepalive" => level.grpc_socket_keepalive = flag(d).map_err(at)?,
            "grpc_set_header" => grpc_headers.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, Written { value: d.args[1].clone(), at: d.at.clone() })),
            "grpc_buffer_size" => level.grpc_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "grpc_connect_timeout" | "grpc_read_timeout" | "grpc_send_timeout" => level.grpc_timeouts[["grpc_connect_timeout", "grpc_read_timeout", "grpc_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
            "fastcgi_read_timeout" => level.fastcgi_read_timeout = millis(&d.args[0]).map_err(at)?,
            "fastcgi_buffer_size" => level.fastcgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "fastcgi_busy_buffers_size" => level.fastcgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
            "fastcgi_limit_rate" => level.fastcgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
            "scgi_buffer_size" => level.scgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "scgi_busy_buffers_size" => level.scgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
            "scgi_limit_rate" => level.scgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
            "uwsgi_buffer_size" => level.uwsgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "uwsgi_busy_buffers_size" => level.uwsgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
            "uwsgi_limit_rate" => level.uwsgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
            "uwsgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                (Ok(n @ 1..), Ok(size @ 1..)) => level.uwsgi_buffers = (n as usize, size as usize),
                _ => return Err(invalid()),
            },
            "scgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                (Ok(n @ 1..), Ok(size @ 1..)) => level.scgi_buffers = (n as usize, size as usize),
                _ => return Err(invalid()),
            },
            "fastcgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                (Ok(n @ 1..), Ok(size @ 1..)) => level.fastcgi_buffers = (n as usize, size as usize),
                _ => return Err(invalid()),
            },
            "fastcgi_pass_request_body" => level.fastcgi_pass_request_body = flag(d).map_err(at)?,
            "fastcgi_pass_request_headers" => level.fastcgi_pass_request_headers = flag(d).map_err(at)?,
            "fastcgi_keep_conn" => level.fastcgi_keep_conn = flag(d).map_err(at)?,
            "fastcgi_request_buffering" => level.fastcgi_request_buffering = flag(d).map_err(at)?,
            "fastcgi_intercept_errors" => level.fastcgi_intercept_errors = flag(d).map_err(at)?,
            "fastcgi_next_upstream" => {
                const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_503", "http_403", "http_404", "http_429", "non_idempotent", "updating", "off"];
                if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                level.fastcgi_next_upstream = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
            }
            "fastcgi_param" => {
                if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                // Analysis finds fastcgi_param among the directives it keeps, as it did when twinx left it out.
                if fastcgi_params.is_none() { level.skipped.retain(|s| s.name != "fastcgi_param"); }
                fastcgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
                let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == HTTP { "http" } else if ctx == SRV { "server" } else { "location" } };
                SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                level.skipped.push(kept);
                level.skipped_own += 1;
            }
            "fastcgi_catch_stderr" => catch_stderr.get_or_insert_default().push(d.args[0].clone()),
            "fastcgi_split_path_info" | "fastcgi_index" => {
                if d.name == "fastcgi_index" {
                    level.fastcgi_index = Some(d.args[0].clone());
                } else {
                    let re = regex::Regex::new(&d.args[0]).map_err(|e| at(format!("pcre2_compile() failed: {e}")))?;
                    if re.captures_len() != 3 { return Err(at(format!("pattern \"{}\" must have 2 captures", d.args[0]))); }
                    level.fastcgi_split_path_info = Some(re);
                }
                // Analysis finds them among the directives it keeps, as it did when twinx left them out.
                let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == HTTP { "http" } else if ctx == SRV { "server" } else { "location" } };
                SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                level.skipped.push(kept);
                level.skipped_own += 1;
            }
            "fastcgi_pass" => {
                level.fastcgi = Some(Arc::new(self.proxy(&format!("http://{}", d.args[0])).map_err(at)?));
                // Analysis finds fastcgi_pass among the directives it keeps, as it did when twinx left it out.
                let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == LIF { "if" } else { "location" } };
                SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                level.skipped.push(kept);
                level.skipped_own += 1;
            }
            "memcached_pass" => level.memcached = Some(Arc::new(self.proxy(&format!("http://{}", d.args[0])).map_err(at)?)),
            "memcached_bind" => level.memcached_bind = proxy_bind(&d.args).map_err(at)?,
            "memcached_socket_keepalive" => level.memcached_socket_keepalive = flag(d).map_err(at)?,
            "memcached_buffer_size" => level.memcached_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
            "memcached_connect_timeout" => level.memcached_timeouts[0] = millis(&d.args[0]).map_err(at)?,
            "memcached_send_timeout" => level.memcached_timeouts[1] = millis(&d.args[0]).map_err(at)?,
            "memcached_read_timeout" => level.memcached_timeouts[2] = millis(&d.args[0]).map_err(at)?,
            "memcached_next_upstream_tries" => level.memcached_next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "memcached_next_upstream_timeout" => level.memcached_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
            "memcached_gzip_flag" => level.memcached_gzip_flag = d.args[0].parse().map_err(|_| invalid())?,
            "memcached_next_upstream" => {
                const VALUES: &[&str] = &["error", "timeout", "invalid_response", "not_found", "off"];
                if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                level.memcached_next_upstream = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
            }
            "grpc_next_upstream" => {
                const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_502", "http_503", "http_504", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                level.grpc_next_upstream.0 = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
            }
            "scgi_next_upstream" | "uwsgi_next_upstream" => {
                const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_503", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                (if d.name == "uwsgi_next_upstream" { &mut level.uwsgi_next_upstream } else { &mut level.scgi_next_upstream }).0 = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
            }
            "uwsgi_next_upstream_tries" => level.uwsgi_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "uwsgi_next_upstream_timeout" => level.uwsgi_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
            "uwsgi_bind" => level.uwsgi_bind = proxy_bind(&d.args).map_err(at)?,
            "uwsgi_socket_keepalive" => level.uwsgi_socket_keepalive = flag(d).map_err(at)?,
            "uwsgi_connect_timeout" | "uwsgi_read_timeout" | "uwsgi_send_timeout" => level.uwsgi_timeouts[["uwsgi_connect_timeout", "uwsgi_read_timeout", "uwsgi_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
            "scgi_next_upstream_tries" => level.scgi_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "scgi_next_upstream_timeout" => level.scgi_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
            "scgi_bind" => level.scgi_bind = proxy_bind(&d.args).map_err(at)?,
            "scgi_socket_keepalive" => level.scgi_socket_keepalive = flag(d).map_err(at)?,
            "scgi_connect_timeout" | "scgi_read_timeout" | "scgi_send_timeout" => level.scgi_timeouts[["scgi_connect_timeout", "scgi_read_timeout", "scgi_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
            "grpc_next_upstream_tries" => level.grpc_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "grpc_next_upstream_timeout" => level.grpc_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
            "grpc_intercept_errors" => level.grpc_intercept_errors = flag(d).map_err(at)?,
            "fastcgi_hide_header" => fastcgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "fastcgi_pass_header" => fastcgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "grpc_hide_header" => grpc_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "scgi_hide_header" => scgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "scgi_pass_header" => scgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "scgi_intercept_errors" => level.scgi_intercept_errors = flag(d).map_err(at)?,
            "scgi_force_ranges" => level.scgi_force_ranges = flag(d).map_err(at)?,
            "scgi_ignore_client_abort" => level.scgi_ignore_client_abort = flag(d).map_err(at)?,
            "uwsgi_hide_header" => uwsgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "uwsgi_pass_header" => uwsgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "uwsgi_intercept_errors" => level.uwsgi_intercept_errors = flag(d).map_err(at)?,
            "uwsgi_force_ranges" => level.uwsgi_force_ranges = flag(d).map_err(at)?,
            "uwsgi_ignore_client_abort" => level.uwsgi_ignore_client_abort = flag(d).map_err(at)?,
            "uwsgi_string" => level.uwsgi_string = Some(d.args[0].clone()),
            "grpc_pass_header" => grpc_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "fastcgi_buffering" => level.fastcgi_buffering = flag(d).map_err(at)?,
            "fastcgi_force_ranges" => level.fastcgi_force_ranges = flag(d).map_err(at)?,
            "proxy_ignore_headers" | "fastcgi_ignore_headers" | "grpc_ignore_headers" | "scgi_ignore_headers" | "uwsgi_ignore_headers" => {
                const VALUES: &[&str] = &["x-accel-redirect", "x-accel-expires", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset", "expires", "cache-control", "set-cookie", "vary"];
                let all = block.iter().filter(|v| v.name == d.name).flat_map(|v| v.args.iter().map(move |a| (a, &v.at)));
                *match d.name.as_str() { "proxy_ignore_headers" => &mut level.proxy_ignore_headers, "fastcgi_ignore_headers" => &mut level.fastcgi_ignore_headers, "scgi_ignore_headers" => &mut level.scgi_ignore_headers, "uwsgi_ignore_headers" => &mut level.uwsgi_ignore_headers, _ => &mut level.grpc_ignore_headers } = all.map(|(a, at)| Some(a.to_ascii_lowercase()).filter(|l| VALUES.contains(&l.as_str())).ok_or_else(|| format!("invalid value \"{a}\" in {at}"))).collect::<Result<_, _>>()?;
            }
            "fastcgi_send_lowat" | "proxy_send_lowat" => {
                size(&d.args[0]).map_err(|_| invalid())?;
                self.obsolete.push(format!("\"{}\" is not supported, ignored in {}", d.name, d.at));
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}
