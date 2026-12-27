use super::*;
use crate::nginx_version::before;

pub const PROXY_DIRECTIVES: &[Spec] = &[
    ("proxy_pass", SSRV, 1, 1, false),
    ("proxy_connect_timeout", SSM, 1, 1, false),
    ("proxy_bind", SSM, 1, 2, false),
    ("proxy_next_upstream", SSM, 1, 1, false),
    ("proxy_socket_keepalive", SSM, 1, 1, false),
    ("proxy_next_upstream_tries", SSM, 1, 1, false),
    ("proxy_next_upstream_timeout", SSM, 1, 1, false),
    ("proxy_buffer_size", SSM, 1, 1, false),
    ("proxy_pass", LOC | LIF | LMT, 1, 1, false),
    ("proxy_pass_trailers", HSL, 1, 1, false),
    ("proxy_method", HSL, 1, 1, false),
    ("proxy_set_body", HSL, 1, 1, false),
    ("proxy_set_header", HSL, 2, 2, false),
    ("proxy_hide_header", HSL, 1, 1, false),
    ("proxy_pass_header", HSL, 1, 1, false),
    ("proxy_next_upstream", HSL, 1, usize::MAX, false),
    ("proxy_next_upstream_tries", HSL, 1, 1, false),
    ("proxy_next_upstream_timeout", HSL, 1, 1, false),
    ("proxy_intercept_errors", HSL, 1, 1, false),
    ("proxy_pass_request_headers", HSL, 1, 1, false),
    ("proxy_pass_request_body", HSL, 1, 1, false),
    ("proxy_connect_timeout", HSL, 1, 1, false),
    ("proxy_read_timeout", HSL, 1, 1, false),
    ("proxy_send_timeout", HSL, 1, 1, false),
    ("proxy_buffer_size", HSL, 1, 1, false),
    ("proxy_buffering", HSL, 1, 1, false),
    ("proxy_ignore_client_abort", HSL, 1, 1, false),
    ("proxy_socket_keepalive", HSL, 1, 1, false),
    ("proxy_force_ranges", HSL, 1, 1, false),
    ("proxy_request_buffering", HSL, 1, 1, false),
    ("proxy_http_version", HSL, 1, 1, false),
    ("proxy_bind", HSL, 1, 2, false),
    ("proxy_buffers", HSL, 2, 2, false),
    ("proxy_busy_buffers_size", HSL, 1, 1, false),
    ("proxy_cookie_domain", HSL, 1, 2, false),
    ("proxy_cookie_path", HSL, 1, 2, false),
    ("proxy_redirect", HSL, 1, 2, false),
    ("proxy_cookie_flags", HSL, 1, 4, false),
    ("proxy_limit_rate", HSL, 1, 1, false),
];

pub fn proxy_pass_slashes(block: &[Directive]) -> Vec<(String, String)> {
    fn uri(pass: &str) -> Option<&str> {
        let lower = pass.to_ascii_lowercase();
        let rest = &pass[["http://", "https://"].iter().find(|s| lower.starts_with(*s))?.len()..];
        if rest.get(..5).is_some_and(|r| r.eq_ignore_ascii_case("unix:")) { return rest[5..].find(':').map(|i| &rest[5 + i + 1..]) }
        rest.find('/').map(|i| &rest[i..])
    }
    fn walk(block: &[Directive], out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location")) {
            let inner = d.block.as_deref().unwrap_or_default();
            walk(inner, out);
            if d.name != "location" || inner.iter().any(|e| e.name == "rewrite") { continue }
            let loc = match d.args.as_slice() {
                [m, l] if m == "^~" => l.as_str(),
                [l] if l.starts_with("^~") => &l[2..],
                [l] if !l.starts_with(['=', '~', '@']) => l.as_str(),
                _ => continue,
            };
            let Some(pass) = inner.iter().find(|e| e.name == "proxy_pass" && e.args.len() == 1 && !e.args[0].contains('$')) else { continue };
            let Some(to) = uri(&pass.args[0]).filter(|u| !u.is_empty()) else { continue };
            let (request, sent) = match (loc.ends_with('/'), to.ends_with('/')) {
                (true, false) => (format!("{loc}x"), format!("{to}x")),
                (false, true) => (format!("{loc}/x"), format!("{to}/x")),
                _ => continue,
            };
            out.push((pass.at.clone(), format!("\"proxy_pass {}\" in location \"{loc}\" of {} sends a request for \"{request}\" upstream as \"{sent}\", as the location and the URI part disagree about the trailing slash", pass.args[0], d.at)));
        }
    }
    let mut out = Vec::new();
    walk(block, &mut out);
    out
}

impl Builder<'_> {
    pub fn proxy_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { proxy_headers, hidden, passed, cookies, flags, redirects, own_proxy, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "proxy_cookie_domain" | "proxy_cookie_path" => {
                let i = d.name.ends_with("path") as usize;
                if before("1.19") && matches!(cookies[i], Some(None)) { return Ok(true) }
                let rewrite = cookie_rewrite(&self.names, &d.args, d.name.ends_with("domain")).map_err(at)?;
                if before("1.19") && rewrite.is_none() { cookies[i] = Some(None); return Ok(true) }
                match (&mut cookies[i], rewrite) {
                    (None, rewrite) => cookies[i] = Some(rewrite.map(|r| vec![r])),
                    (Some(Some(list)), Some(rewrite)) => list.push(rewrite), _ => return Err(at(format!("\"{}\" directive is duplicate", d.name))),
                }
            }
            "proxy_cookie_flags" => {
                let duplicate = || at("\"proxy_cookie_flags\" directive is duplicate".into());
                if matches!(flags, Some(None)) { return Err(duplicate()); }
                let rule = cookie_flags(&self.names, &d.args).map_err(at)?;
                if rule.is_none() && flags.is_some() { return Err(duplicate()); }
                *flags = Some(rule.map(|rule| flags.take().flatten().unwrap_or_default().into_iter().chain([rule]).collect()));
            }
            "proxy_pass" => {
                let proxy = self.record_pass(PassModule::Proxy, d).map_err(at)?;
                if let Some(name) = self.unresolved_name(&proxy) {
                    self.note(&d.at, format!("host \"{name}\" not resolved"));
                }
                if proxy.uri.is_some() && (self.location_no_uri || ctx == LIF || ctx == LMT) {
                    let predicate = if crate::nginx_version::since("1.31") { "or inside predicate location, " } else { "" };
                    return Err(at(format!("\"proxy_pass\" cannot have URI part in location given by regular expression, {predicate}or inside named location, or inside \"if\" statement, or inside \"limit_except\" block")));
                }
                level.pass_facts = Some(PassFacts::of(&proxy));
                (level.proxy_id, level.fastcgi_id, level.memcached_id) = (Some(std::ptr::from_ref(d) as usize), None, None);
                (*own_proxy, level.grpc, level.uwsgi, level.scgi) = (true, false, false, false);
                level.proxy_pass = Some(Written { value: d.args[0].clone(), at: d.at.clone() });
                level.proxy_default_host = if before("1.29") { Some(self.template("$proxy_host").map_err(at)?).filter(|t| !matches!(t.0[..], [Part::Var(crate::vars::Var::ProxyHost)])) } else { None };
            }
            "proxy_pass_trailers" => level.proxy_pass_trailers = flag(d).map_err(at)?,
            "proxy_redirect" => {
                if before("1.19") && matches!(redirects, Some(None)) { return Ok(true) }
                if before("1.19") && d.args == ["false"] { self.obsolete.push(at("invalid parameter \"false\", use \"off\" instead".into())) }
                if before("1.19") && (d.args == ["off"] || d.args == ["false"]) { *redirects = Some(None); return Ok(true) }
                let rule = if d.args == ["default"] {
                    let (proxy, written) = level.pass_facts.as_ref().zip(level.proxy_pass.as_ref()).filter(|_| *own_proxy).ok_or_else(|| at("\"proxy_redirect default\" should be placed after the \"proxy_pass\" directive".into()))?;
                    Some(self.default_redirect(proxy, &written.value).ok_or_else(|| at("\"proxy_redirect default\" cannot be used with \"proxy_pass\" directive with variables".into()))?)
                } else {
                    cookie_rewrite(&self.names, &d.args, false).map_err(at)?
                };
                match (&mut *redirects, rule) {
                    (None, rule) => *redirects = Some(rule.map(|r| vec![r])),
                    (Some(Some(list)), Some(rule)) => list.push(rule), _ => return Err(at("\"proxy_redirect\" directive is duplicate".into())),
                }
            }
            "proxy_buffer_size" => level.proxy_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
            "proxy_busy_buffers_size" => level.proxy_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())?),
            "proxy_buffering" => level.proxy_buffering = flag(d).map_err(at)?,
            "proxy_ignore_client_abort" => level.proxy_ignore_client_abort = flag(d).map_err(at)?,
            "proxy_socket_keepalive" => level.proxy_socket_keepalive = flag(d).map_err(at)?,
            "proxy_force_ranges" => level.proxy_force_ranges = flag(d).map_err(at)?,
            "proxy_request_buffering" => level.proxy_request_buffering = flag(d).map_err(at)?,
            "proxy_http_version" => {
                let version = crate::units::word(&d.args[0], &[("1.0", 0), ("1.1", 1), ("2", 2)]).map_err(at)?;
                (level.proxy_http_11, level.proxy_h2) = (version > 0, version == 2);
            }
            "proxy_bind" => level.proxy_bind = proxy_bind(&self.names, &d.args).map_err(at)?,
            "proxy_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                (Ok(n @ 1..), Ok(size @ 1..)) => level.proxy_buffers = (n, size),
                _ => return Err(invalid()),
            },
            "proxy_set_header" => proxy_headers.get_or_insert_default().push((d.args[0].clone(), self.template(&d.args[1]).map_err(at)?, Written { value: d.args[1].clone(), at: d.at.clone() })),
            "proxy_connect_timeout" => level.proxy_connect_timeout = millis(&d.args[0]).map_err(at)?,
            "proxy_read_timeout" => level.proxy_read_timeout = millis(&d.args[0]).map_err(at)?,
            "proxy_send_timeout" => level.proxy_send_timeout = millis(&d.args[0]).map_err(at)?,
            "proxy_intercept_errors" => level.proxy_intercept_errors = flag(d).map_err(at)?,
            "proxy_pass_request_headers" => level.proxy_pass_request_headers = flag(d).map_err(at)?,
            "proxy_pass_request_body" => level.proxy_pass_request_body = flag(d).map_err(at)?,
            "proxy_next_upstream" => {
                level.proxy_next_upstream = bitmask::chosen(&d.name, &d.args).map_err(at)?;
            }
            "proxy_next_upstream_tries" => level.proxy_next_upstream_tries = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "proxy_next_upstream_timeout" => level.proxy_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
            "proxy_hide_header" => hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "proxy_pass_header" => passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
            "proxy_method" => level.proxy_method = Some(self.template(&d.args[0]).map_err(at)?),
            "proxy_set_body" => level.proxy_set_body = Some(self.template(&d.args[0]).map_err(at)?),
            "proxy_limit_rate" => level.proxy_limit_rate = crate::units::upstream_rate(&self.names, &d.args[0]).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! proxy_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub proxy_cookie_domain: Option<Vec<CookieRewrite>>,
    pub proxy_cookie_path: Option<Vec<CookieRewrite>>,
    pub proxy_cookie_flags: Option<Vec<CookieFlags>>,
    pub proxy_redirect: Option<Vec<CookieRewrite>> = Some(Vec::new()),
    pub proxy: K::Proxy,
    pub proxy_id: Option<usize>,
    pub pass_facts: Option<PassFacts>,
    pub proxy_pass: Option<Written>,
    pub proxy_default_host: Option<Template>,
    pub proxy_set_header: Vec<(String, Template, Written)>,
    pub proxy_hide_header: Vec<String>,
    pub proxy_pass_header: Vec<String>,
    pub proxy_intercept_errors: bool,
    pub proxy_pass_request_headers: bool = true,
    pub proxy_pass_request_body: bool = true,
    pub proxy_request_buffering: bool = true,
    pub proxy_http_11: bool = crate::nginx_version::since("1.29"),
    pub proxy_h2: bool,
    pub proxy_pass_trailers: bool,
    pub proxy_buffer_size: K::Size = 4 << 10,
    pub proxy_buffering: bool = true,
    pub proxy_force_ranges: bool,
    pub proxy_buffers: (K::Size, K::Size) = (8, 4 << 10),
    pub proxy_busy_buffers_size: Option<K::Size>,
    pub proxy_next_upstream: Vec<String> = vec!["error".into(), "timeout".into()],
    pub proxy_next_upstream_tries: K::Size,
    pub proxy_next_upstream_timeout: Duration,
    pub proxy_connect_timeout: Duration = Duration::from_secs(60),
    pub proxy_read_timeout: Duration = Duration::from_secs(60),
    pub proxy_send_timeout: Duration = Duration::from_secs(60),
    pub proxy_bind: Option<(Template, bool)>,
    pub proxy_method: Option<Template>,
    pub proxy_set_body: Option<Template>,
    pub proxy_limit_rate: Template,
    pub proxy_ignore_client_abort: bool,
    pub proxy_socket_keepalive: bool,
} } }
