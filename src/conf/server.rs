use super::*;

impl Builder<'_> {
    pub(super) fn server(&mut self, block: &[Directive], parent: &Level, at: &str) -> Result<Server, String> {
        let mut s = Server { listen: Vec::new(), names: Vec::new(), name: "".into(), level: parent.clone(), locations: Vec::new(), children: Vec::new(), ssl: Vec::new(), tls: None, defaults: Vec::new(), defaults_at: Vec::new(), backlogs: Vec::new(), buffers: Vec::new(), ipv6only_off: Vec::new(), sockopts: Vec::new(), reuseport: Vec::new(), http2: Vec::new(), proxy_protocol: Vec::new(), sockets: Vec::new(), binds: Vec::new(), named: false, at: String::new() };
        self.level(block, SRV, &mut s.level)?;
        let mut listens = Vec::new();
        for d in block {
            match d.name.as_str() {
                "listen" => {
                    let addrs = listen_ports(self.host, &d.args[0]).map_err(|e| format!("{e} in {}", d.at))?;
                    if let Some(name) = listen_name(&d.args[0]).filter(|_| crate::config::analyzing()) {
                        crate::config::note(&d.at, format!("host \"{name}\" not resolved"));
                    }
                    let quic = d.args[1..].iter().any(|a| a == "quic");
                    let valued = |a: &String| a.split_once('=').is_some_and(|(name, _)| LISTEN_VALUES.contains(&name));
                    let bad = d.args[1..].iter().position(|a| !LISTEN_WORDS.contains(&a.as_str()) && !valued(a));
                    let http2 = d.args[1..].iter().take(bad.map_or(usize::MAX, |i| i + 1)).filter(|a| *a == "http2").count();
                    self.obsolete.extend(std::iter::repeat_n(format!("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in {}", d.at), http2));
                    if let Some(i) = bad { return Err(format!("invalid parameter \"{}\" in {}", d.args[1 + i], d.at)); }
                    if let Some(a) = d.args[1..].iter().find(|a| a.starts_with("accept_filter=")) {
                        self.ignored.push(format!("accept filters \"{a}\" are not supported on this platform, ignored in {}", d.at));
                    }
                    let options = d.args[1..].iter().any(|a| valued(a) || ["deferred", "bind", "reuseport", "multipath"].contains(&a.as_str()));
                    let default = d.args[1..].iter().any(|a| a == "default_server" || a == "default");
                    for a in &addrs {
                        if listens.contains(&(*a, quic)) { return Err(format!("a duplicate listen {a} in {}", d.at)); }
                        listens.push((*a, quic));
                        let given = self.listens.entry((*a, quic)).or_default();
                        if options && given.1 { return Err(format!("duplicate listen options for {a} in {}", d.at)); }
                        if default && given.0 { return Err(format!("a duplicate default server for {a} in {}", d.at)); }
                        *given = (given.0 || default, given.1 || options);
                    }
                    if options && !quic { s.binds.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "ssl") { s.ssl.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "http2") { s.http2.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "proxy_protocol") { s.proxy_protocol.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "reuseport") { s.reuseport.extend(addrs.iter().map(|a| (*a, quic))); }
                    if default { s.defaults.extend(&addrs); s.defaults_at.extend(addrs.iter().map(|a| (*a, d.at.clone()))); }
                    for a in d.args[1..].iter().filter_map(|a| a.strip_prefix("backlog=")) {
                        let n = a.parse::<i32>().ok().filter(|n| *n != 0).ok_or_else(|| format!("invalid backlog \"{a}\" in {}", d.at))?;
                        s.backlogs.extend(addrs.iter().map(|addr| (*addr, n)));
                    }
                    let buffer = |name: &str| d.args[1..].iter().rev().find_map(|a| a.strip_prefix(name)).and_then(|v| size(v).ok()).map(|n| n as usize);
                    if let b @ [Some(_), _] | b @ [_, Some(_)] = [buffer("rcvbuf="), buffer("sndbuf=")] { s.buffers.extend(addrs.iter().map(|addr| (*addr, b))); }
                    let mut opts = SockOpts::default();
                    for a in &d.args[1..] {
                        let (name, value) = a.split_once('=').unwrap_or((a.as_str(), ""));
                        let ok = match name {
                            "rcvbuf" | "sndbuf" => size(value).is_ok(),
                            "fastopen" => value.parse::<i64>().ok().filter(|_| atoi(value)).map(|n| opts.fastopen = Some(n as i32)).is_some(),
                            "so_keepalive" => so_keepalive(value, opts.keepalive).map(|k| opts.keepalive = Some(k)).is_some(),
                            "deferred" => { opts.deferred = true; true }
                            "multipath" => { opts.multipath = true; true }
                            _ => true,
                        };
                        if ok { continue }
                        if name == "so_keepalive" { return Err(format!("invalid so_keepalive value: \"{value}\" in {}", d.at)); }
                        return Err(format!("invalid {name} \"{a}\" in {}", d.at));
                    }
                    if opts != SockOpts::default() { s.sockopts.extend(addrs.iter().filter(|_| !quic).map(|addr| (*addr, opts))); }
                    let mut ipv6only = true;
                    for a in d.args[1..].iter().filter_map(|a| a.strip_prefix("ipv6only=")) {
                        ipv6only = match a {
                            "on" => true,
                            "off" => false,
                            _ if a.starts_with('o') => return Err(format!("invalid ipv6only flags \"{a}\" in {}", d.at)),
                            _ => return Err(format!("invalid parameter \"ipv6only={a}\" in {}", d.at)),
                        };
                    }
                    if quic {
                        let has = |w: &str| d.args[1..].iter().any(|a| a == w || a.split_once('=').is_some_and(|(n, _)| n == w));
                        let given = [("fastopen", opts.fastopen.is_some()), ("backlog", has("backlog")), ("deferred", opts.deferred), ("multipath", has("multipath")), ("ssl", has("ssl")), ("http2", has("http2")), ("so_keepalive", opts.keepalive.is_some()), ("proxy_protocol", has("proxy_protocol"))];
                        if let Some((name, _)) = given.iter().find(|(_, on)| *on) { return Err(format!("\"listen\" directive \"{name}\" parameter is incompatible with \"quic\" in {}", d.at)); }
                    }
                    if !ipv6only { s.ipv6only_off.extend(&addrs); }
                    s.listen.extend(addrs);
                }
                "server_name" => {
                    if s.names.is_empty() { s.name = d.args[0].strip_prefix('.').unwrap_or(&d.args[0]).into(); }
                    for n in &d.args { s.names.extend(server_name(n).map_err(|e| format!("{e} in {}", d.at))?); }
                }
                _ => {}
            }
        }
        if s.listen.is_empty() { s.listen.push(SocketAddr::from(([0, 0, 0, 0], 80))); }
        s.sockets = if listens.is_empty() { vec![(s.listen[0], false)] } else { listens };
        let l = &s.level;
        if let Some(cert) = l.ssl_certificate.get(l.ssl_certificate_key.len()) {
            return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", cert.strip_prefix(self.prefix).unwrap_or(cert).display()));
        }
        if !l.ssl_certificate.is_empty() || l.ssl_reject_handshake {
            if [1, 2].contains(&l.ssl_verify_client) && l.ssl_client_certificate.is_none() && l.ssl_trusted_certificate.is_none() { return Err("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client".into()) }
            if l.ssl_ocsp.is_some() && l.ssl_verify_client == 3 { return Err("\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"".into()) }
            if let Some(url) = l.ssl_ocsp_responder.as_ref().filter(|u| l.ssl_ocsp.is_some() && !u.starts_with("http://")) { return Err(format!("invalid URL prefix in OCSP responder \"{url}\" in resolver")) }
        }
        let client_ca = l.ssl_client_certificate.as_ref().filter(|_| l.ssl_verify_client > 0);
        let trust: Vec<&Path> = [l.ssl_trusted_certificate.as_ref(), client_ca].into_iter().flatten().map(PathBuf::as_path).collect();
        if let Some((list, at)) = l.ssl_ciphers.as_ref().filter(|_| !l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            if !crate::config::analyzing() {
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Ciphers { list: list.clone(), protocols: l.ssl_protocols, at: at.clone() })));
            } else if let Err(e) = crate::tls::server_ciphers(list, l.ssl_protocols) {
                if e.ends_with("is not implemented by twinx") { crate::config::note(at, e) }
            }
        }
        let sessions = &l.ssl_sessions;
        if sessions.early_data && sessions.tickets && !l.ssl_session_ticket_key.is_empty() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            let what = "\"ssl_session_ticket_key\" with \"ssl_early_data on\" is not implemented by twinx".to_string();
            let at = block.iter().rev().find(|d| d.name == "ssl_early_data" || d.name == "ssl_session_ticket_key").map_or(at, |d| d.at.as_str());
            if crate::config::analyzing() { crate::config::note(at, what) } else { return Err(format!("{what} in {at}")) }
        }
        let mut options = crate::tls::Options { verify: l.ssl_verify_client > 0, sessions: l.ssl_sessions, compress: l.ssl_certificate_compression, ciphers: l.ssl_ciphers.as_ref().map(|c| c.0.clone()), protocols: l.ssl_protocols, prefer: l.ssl_prefer_server_ciphers, curves: l.ssl_ecdh_curve.clone(), crl: l.ssl_crl.clone(), depth: l.ssl_verify_depth, ocsp: l.ssl_ocsp.map(|leaf| crate::ocsp::Ocsp { leaf, responder: l.ssl_ocsp_responder.clone(), cache: l.ssl_ocsp_cache.clone() }), ticket_keys: l.ssl_session_ticket_key.clone(), stapling: l.ssl_stapling.then(|| crate::tls::Stapling { verify: l.ssl_stapling_verify, responder: l.ssl_stapling_responder.clone(), file: l.ssl_stapling_file.clone() }), client_ca: l.ssl_client_certificate.clone(), tls13: None, ktls: false };
        let extra = match server_conf_commands("ssl_conf_command", &l.ssl_conf_command, &mut options) {
            Err(_) if l.ssl_certificate.is_empty() && !l.ssl_reject_handshake => [Vec::new(), Vec::new()],
            r => r?,
        };
        let pairs = l.ssl_certificate.iter().zip(&l.ssl_certificate_key).chain(extra[0].iter().zip(&extra[1]));
        let files: Vec<(PathBuf, PathBuf)> = pairs.map(|(cert, key)| (cert.clone(), key.clone())).collect();
        let named = files.iter().any(|(cert, key)| [cert, key].iter().any(|p| p.to_string_lossy().contains('$')));
        if !crate::config::analyzing() {
            let load = ssl::ServerLoad { passwords: l.ssl_password_file.clone(), named: named.then(|| (l.ssl_certificate_cache.clone(), self.prefix.to_path_buf())), trust: trust.iter().map(|p| p.to_path_buf()).collect(), options, files };
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Server(Box::new(load)))));
        }
        if let Some(file) = l.ssl_dhparam.as_ref().filter(|_| (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) && !crate::config::analyzing()) {
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Dhparam(file.clone()))));
        }
        let level = s.level.clone();
        s.children = self.locations(block, None, &level, &mut s.locations)?;
        s.named = s.locations.iter().any(|l| matches!(l.kind, Match::Named));
        let names = s.names.clone();
        for level in std::iter::once(&mut s.level).chain(s.locations.iter_mut().map(|l| &mut l.level)) {
            if let Some(referers) = level.referers.as_mut().filter(|r| r.server_names) { std::sync::Arc::make_mut(referers).add_server_names(&names); }
        }
        Ok(s)
    }

    pub(super) fn locations(&mut self, block: &[Directive], around: Option<(Kind, &str)>, parent: &Level, out: &mut Vec<Location>) -> Result<Vec<usize>, String> {
        let mut children = Vec::new();
        for d in block.iter().filter(|d| d.name == "location") {
            let mut level = Level { proxy: None, grpc: false, scgi: false, fastcgi: None, memcached: None, stub_status: false, empty_gif: false, mp4: false, flv: false, try_files: None, script: Vec::new(), limit_except: None, ..parent.clone() };
            let inner = d.block.as_deref().unwrap_or_default();
            let (kind, path) = location(&d.args).map_err(|e| format!("{e} in {}", d.at))?;
            nested(&kind, &path, around).map_err(|e| format!("{e} in {}", d.at))?;
            self.location = d.args.last().cloned().unwrap_or_default();
            self.location_no_uri = matches!(kind, Match::Regex(_) | Match::Named);
            self.level(inner, LOC, &mut level)?;
            let auto_redirect = level.proxy.is_some() && path.ends_with('/') && !matches!(kind, Match::Regex(_));
            if inner.iter().any(|d| d.name == "alias") { level.alias_len = (!matches!(kind, Match::Regex(_))).then_some(path.len()); }
            let name = path.clone();
            let around = match &kind { Match::Exact => Kind::Exact, Match::Named => Kind::Named, Match::Regex(_) => Kind::Regex, _ => Kind::Prefix };
            let index = out.len();
            out.push(Location { kind, path, level: level.clone(), auto_redirect, children: Vec::new(), at: d.at.clone(), args: d.args.clone() });
            out[index].children = self.locations(inner, Some((around, &name)), &level, out)?;
            children.push(index);
        }
        Ok(children)
    }

    pub(super) fn level(&mut self, block: &[Directive], ctx: u16, level: &mut Level) -> Result<(), String> {
        if crate::config::analyzing() { level.take_skipped(block, &self.skips) }
        let mut limit = None;
        let mut p = Pending::default();
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            if crate::config::analyzing() {
                let named = |name: &str| conf_command_file(name);
                let file = if d.name.ends_with("ssl_conf_command") { d.args.get(1).filter(|_| named(&d.args[0])) } else { d.args.first().filter(|_| TLS_FILES.contains(&d.name.as_str())) };
                if let Some(file) = file.filter(|f| !f.contains('$')) { crate::config::note(&d.at, format!("{} \"{file}\" not loaded", d.name)) }
            }
            let at = |e: String| format!("{e} in {}", d.at);
            if self.ssl_directive(block, i, d, ctx, level, &mut p)? || self.proxy_directive(block, i, d, ctx, level, &mut p)? || self.backends_directive(block, i, d, ctx, level, &mut p)? || self.cache_directive(block, i, d, ctx, level, &mut p)? || self.rewrite_directive(block, i, d, ctx, level, &mut p)? || self.location_directive(block, i, d, ctx, level, &mut p)? || self.access_directive(block, i, d, ctx, level, &mut p)? || self.log_directive(block, i, d, ctx, level, &mut p)? || self.gzip_directive(block, i, d, ctx, level, &mut p)? || self.http2_directive(block, i, d, ctx, level, &mut p)? || self.quic_directive(block, i, d, ctx, level, &mut p)? || self.ssi_directive(block, i, d, ctx, level, &mut p)? || self.filter_directive(block, i, d, ctx, level, &mut p)? || self.charset_directive(block, i, d, ctx, level, &mut p)? || self.dav_directive(block, i, d, ctx, level, &mut p)? || self.mirror_directive(block, i, d, ctx, level, &mut p)? || self.media_directive(block, i, d, ctx, level, &mut p)? || self.http_directive(block, i, d, ctx, level, &mut p)? { continue; }
            match d.name.as_str() {
                "limit_except" => {
                    const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "MKCOL", "COPY", "MOVE", "OPTIONS", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK", "PATCH"];
                    if let Some(m) = d.args.iter().find(|m| !METHODS.contains(&m.as_str())) { return Err(at(format!("invalid method \"{m}\""))); }
                    let get = d.args.iter().any(|m| m == "GET").then(|| "HEAD".to_string());
                    limit = Some((d.args.iter().cloned().chain(get).collect::<Vec<_>>(), d));
                }
                _ => {}
            }
        }
        let Pending { certs, commands, ticket_keys, proxy_headers, grpc_headers, uwsgi_params, scgi_params, fastcgi_params, catch_stderr, hidden, passed, fastcgi_hidden, fastcgi_passed, grpc_hidden, grpc_passed, scgi_hidden, scgi_passed, uwsgi_hidden, uwsgi_passed, cookies, flags, redirects, own_proxy, own_tls, logs, errors, pages, types, ifs, auth_sets, limits, conns, real_from, access, secure_link, headers, trailers, mirrors, browser, subs, disables, .. } = p;
        if let Some(logs) = logs { level.access_log = logs; }
        if let Some(errors) = errors { level.error_log = errors; }
        level.add_header = inherited(level.add_inherit[0], std::mem::take(&mut level.add_header), headers);
        level.add_trailer = inherited(level.add_inherit[1], std::mem::take(&mut level.add_trailer), trailers);
        if let Some(pages) = pages { level.error_page = pages; }
        let [certificates, keys] = certs;
        if let Some(c) = certificates { level.ssl_certificate = c; }
        if let Some(k) = keys { level.ssl_certificate_key = k; }
        if let Some(c) = commands { level.ssl_conf_command = c; }
        if let Some(k) = ticket_keys { level.ssl_session_ticket_key = k; }
        if let Some(headers) = proxy_headers { level.proxy_set_header = headers; }
        if let Some(m) = mirrors { level.mirror = m; }
        if let Some(b) = browser { level.browser = Some(Arc::new(b.merged(level.browser.as_deref()))); }
        if let Some(headers) = grpc_headers { level.grpc_set_header = headers; }
        if let Some(params) = fastcgi_params { level.fastcgi_param = params; }
        if let Some(params) = uwsgi_params { level.uwsgi_param = params; }
        if let Some(params) = scgi_params { level.scgi_param = params; }
        if let Some(c) = catch_stderr { level.fastcgi_catch_stderr = c; }
        if let Some(sets) = auth_sets { level.auth_request_set = sets; }
        if let Some(subs) = subs { level.sub_filter = subs; }
        if let Some(d) = disables { level.gzip_disable = d; }
        if let Some(limits) = limits { level.limit_req = limits; }
        if let Some(conns) = conns { level.limit_conn = conns; }
        if let Some(from) = real_from { level.real_ip_from = from; }
        if let Some(access) = access { level.access = access; }
        if let Some(types) = types { level.types = Some(Arc::new(types)); }
        if let Some(hidden) = hidden { level.proxy_hide_header = hidden; }
        if let Some(passed) = passed { level.proxy_pass_header = passed; }
        if let Some(hidden) = fastcgi_hidden { level.fastcgi_hide_header = hidden; }
        if let Some(passed) = fastcgi_passed { level.fastcgi_pass_header = passed; }
        if let Some(hidden) = grpc_hidden { level.grpc_hide_header = hidden; }
        if let Some(passed) = grpc_passed { level.grpc_pass_header = passed; }
        if let Some(hidden) = scgi_hidden { level.scgi_hide_header = hidden; }
        if let Some(passed) = scgi_passed { level.scgi_pass_header = passed; }
        if let Some(hidden) = uwsgi_hidden { level.uwsgi_hide_header = hidden; }
        if let Some(passed) = uwsgi_passed { level.uwsgi_pass_header = passed; }
        let [domain, path] = cookies;
        if let Some(domain) = domain { level.proxy_cookie_domain = domain; }
        if let Some(path) = path { level.proxy_cookie_path = path; }
        if secure_link.iter().any(Option::is_some) {
            let [variable, md5, secret] = secure_link.map(|d| d.map(|d| &d.args[0]));
            let template = |t: Option<&String>| t.map(|t| self.template(t)).transpose();
            let around = level.secure_link.take().map(|l| (*l).clone()).unwrap_or_default();
            level.secure_link = Some(Arc::new(match secret {
                Some(_) if variable.is_some() || md5.is_some() => return Err(format!("\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\" in {}", secure_link[2].map_or_else(String::new, |d| d.at.to_string()))),
                Some(secret) => crate::secure_link::SecureLink { secret: Some(crate::vars::bytes(secret)), ..Default::default() },
                None => crate::secure_link::SecureLink { variable: template(variable)?.or(around.variable), md5: template(md5)?.or(around.md5), secret: None },
            }));
        }
        if let Some(flags) = flags { level.proxy_cookie_flags = flags; }
        if let Some(redirects) = redirects { level.proxy_redirect = redirects; }
        let ssl = level.proxy.as_ref().is_some_and(|p| p.ssl);
        let used = [ssl && !level.grpc && !level.uwsgi, ssl && level.grpc, ssl && level.uwsgi];
        for (module, name) in ["proxy", "grpc", "uwsgi"].into_iter().enumerate().filter(|m| own_tls[m.0] || used[m.0]) {
            self.ssl_to_tls([&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl][module], used[module], name, own_tls[module])?;
        }
        if level.proxy_redirect.as_ref().is_some_and(Vec::is_empty) && own_proxy {
            level.proxy_redirect = level.proxy.as_ref().and_then(|p| self.default_redirect(p)).map(|r| vec![r]).or(Some(Vec::new()));
        }
        for (i, d) in ifs {
            let mut inner = Level { script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), if ctx == SRV { SIF } else { LIF }, &mut inner)?;
            if let Op::If(_, body, to, _) = &mut level.script[i] { (*body, *to) = (std::mem::take(&mut inner.script), Arc::new(inner)); }
        }
        if let Some((methods, d)) = limit {
            let mut inner = Level { script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), LMT, &mut inner)?;
            level.limit_except = Some((methods, Arc::new(inner), Written { value: d.args.join(" "), at: d.at.clone() }));
        }
        Ok(())
    }
}
