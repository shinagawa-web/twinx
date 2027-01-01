use super::*;
use crate::nginx_version::since;
use crate::server_name::host_named;

impl Builder<'_> {
    pub fn server(&mut self, block: &[Directive], parent: &ReadLevel, at: &str, end: &str, nth: usize) -> Result<ReadServer, String> {
        let mut s = ReadServer { listen: Vec::new(), names: Vec::new(), name: "".into(), level: parent.clone(), locations: Vec::new(), children: Default::default(), ssl: Vec::new(), tls: Default::default(), defaults: Vec::new(), defaults_at: Vec::new(), quic_defaults: Vec::new(), backlogs: Vec::new(), buffers: Vec::new(), ipv6only_off: Vec::new(), sockopts: Vec::new(), reuseport: Vec::new(), http2: Vec::new(), proxy_protocol: Vec::new(), sockets: Vec::new(), binds: Vec::new(), named: false, allows_connect: super::pass_ports::tunnels(block), at: String::new(), tables: Default::default() };
        self.level(block, SRV, &mut s.level)?;
        s.level.access_log_id.get_or_insert(log::DEFAULT_ACCESS_LOG_ID);
        self.inherited_zones_check(&s.level)?;
        let (mut listens, mut listed) = (Vec::new(), HashSet::new());
        for d in block {
            match d.name.as_str() {
                "listen" => {
                    let addrs = listen_ports(self.host, &d.args[0], self.names_noted(), 80).map_err(|e| crate::units::at(d, e))?;
                    if let Some(name) = listen_name(&d.args[0]).filter(|_| self.names_noted()) {
                        self.note(&d.at, format!("host \"{name}\" not resolved"));
                    }
                    let quic = d.args[1..].iter().any(|a| a == "quic");
                    let valued = |a: &String| a.contains('=') && !a.starts_with("accept_filter=");
                    let params = http_listening(&d.args[1..], &d.at);
                    for a in d.args[1..].iter().take(params.as_ref().map_or_else(|(i, _)| i + 1, |_| usize::MAX)) {
                        self.obsolete.extend(crate::listen::superseded(a, &d.at));
                    }
                    let params = params.map_err(|(_, e)| e)?;
                    if let Some(a) = d.args[1..].iter().find(|a| a.starts_with("accept_filter=")) {
                        self.ignored.push(format!("accept filters \"{a}\" are not supported on this platform, ignored in {}", d.at));
                    }
                    let options = d.args[1..].iter().any(|a| valued(a) || ["deferred", "bind", "reuseport", "multipath"].contains(&a.as_str()));
                    let default = d.args[1..].iter().any(|a| a == "default_server" || a == "default");
                    let protocols = ["proxy_protocol", "ssl", "http2"].iter().enumerate().fold(0, |p, (i, w)| p | (u8::from(d.args[1..].iter().any(|a| a == w)) << i));
                    let mut redefined = Vec::new();
                    for a in &addrs {
                        let socket = (a.clone(), quic);
                        if !listed.insert(socket.clone()) { return Err(format!("a duplicate listen {} in {}", shown(self.host, &d.args[0], a), d.at)); }
                        listens.push(socket.clone());
                        let given = self.listens.entry(socket).or_default();
                        if options && given.set { return Err(format!("duplicate listen options for {} in {}", shown(self.host, &d.args[0], a), d.at)); }
                        if default && given.default { return Err(format!("a duplicate default server for {} in {}", shown(self.host, &d.args[0], a), d.at)); }
                        (given.default, given.set) = (given.default || default, given.set || options);
                        redefined.extend(given.protocols(shown(self.host, &d.args[0], a), protocols, options).map(|w| crate::units::at(d, w)));
                    }
                    if options && !quic { s.binds.extend_from_slice(&addrs); }
                    if d.args[1..].iter().any(|a| a == "ssl") { s.ssl.extend_from_slice(&addrs); }
                    if d.args[1..].iter().any(|a| a == "http2") { s.http2.extend_from_slice(&addrs); }
                    if d.args[1..].iter().any(|a| a == "proxy_protocol") { s.proxy_protocol.extend_from_slice(&addrs); }
                    if d.args[1..].iter().any(|a| a == "reuseport") { s.reuseport.extend(addrs.iter().map(|a| (a.clone(), quic))); }
                    if default { s.defaults.extend_from_slice(&addrs); s.defaults_at.extend(addrs.iter().map(|a| (a.clone(), d.at.clone()))); }
                    if default && quic { s.quic_defaults.extend_from_slice(&addrs); }
                    let opts = params.opts;
                    if let Some(n) = params.backlog { s.backlogs.extend(addrs.iter().map(|addr| (addr.clone(), n))); }
                    if params.buffers != [None; 2] { s.buffers.extend(addrs.iter().map(|addr| (addr.clone(), (quic, params.buffers)))); }
                    if opts != SockOpts::default() { s.sockopts.extend(addrs.iter().filter(|_| !quic).map(|addr| (addr.clone(), opts))); }
                    if quic {
                        let has = |w: &str| d.args[1..].iter().any(|a| a == w || a.split_once('=').is_some_and(|(n, _)| n == w));
                        let given = [("fastopen", opts.fastopen.is_some()), ("backlog", has("backlog")), ("deferred", opts.deferred), ("multipath", has("multipath")), ("ssl", has("ssl")), ("http2", has("http2")), ("so_keepalive", opts.keepalive.is_some()), ("proxy_protocol", has("proxy_protocol"))];
                        if let Some((name, _)) = given.iter().find(|(_, on)| *on) { return Err(format!("\"listen\" directive \"{name}\" parameter is incompatible with \"quic\" in {}", d.at)); }
                    }
                    if params.ipv6only_off { s.ipv6only_off.extend(addrs.iter().map(|a| (a.clone(), quic))); }
                    s.listen.extend(addrs);
                    if since("1.23") { self.obsolete.append(&mut redefined) }
                }
                "server_name" => {
                    if s.names.is_empty() { let first = host_named(self.host, &d.args[0]); s.name = if first.starts_with('~') { first.into() } else { first.strip_prefix('.').unwrap_or(&first).to_ascii_lowercase().into() }; }
                    for n in &d.args {
                        let found = server_name(&host_named(self.host, n));
                        if n.contains('/') && !found.as_ref().is_err_and(|e| e.ends_with("is invalid")) { self.obsolete.push(format!("server name \"{n}\" has suspicious symbols in {}", d.at)) }
                        if found.as_ref().is_err_and(|e| e.starts_with("invalid server name or wildcard")) { continue }
                        let found = found.map_err(|e| crate::units::at(d, e))?;
                        regex_captures(&mut self.names, &found);
                        s.names.extend(found);
                    }
                }
                _ => {}
            }
        }
        let mut implicit_warning = None;
        if s.listen.is_empty() {
            let implicit = Socket::from(SocketAddr::from(([0, 0, 0, 0], if self.host.root() { 80 } else { 8000 })));
            s.listen.push(implicit.clone());
            implicit_warning = self.listens.entry((implicit.clone(), false)).or_default().protocols(implicit.to_string(), 0, false).filter(|_| since("1.23")).map(|w| format!("{w} in {end}"));
        }
        s.sockets = if listens.is_empty() { vec![(s.listen[0].clone(), false)] } else { listens };
        let l = &s.level;
        let ssl_on = ssl::last_ssl(block).map_or(self.ssl_on_in_http, |d| ssl::ssl_on(Some(d)));
        if let Some(cert) = l.ssl_certificate.last().filter(|_| l.ssl_certificate_key.len() < l.ssl_certificate.len() && !ssl_on && (!self.analysis || self.block_read(&[Context::Http], Context::HttpServer, nth))) {
            return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", crate::tls::shown_in(self.conf_prefix(), cert)));
        }
        let reads_files = self.analysis && !self.loading && !self.host.files().complete();
        let bad_variable = ssl::bad_variable(self, l);
        let mut missing_ca = None;
        let mut ocsp_addrs = Vec::new();
        if bad_variable.is_none() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            missing_ca = ssl::verify_client_missing_ca(l.ssl_verify_client, l.ssl_client_certificate.is_some(), l.ssl_trusted_certificate.is_some());
            if let Some(e) = missing_ca.filter(|_| !reads_files) { return Err(e.into()) }
        }
        if bad_variable.is_none() && missing_ca.is_none() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            if l.ssl_ocsp.is_some() && l.ssl_verify_client == 3 { return Err("\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"".into()) }
            if l.ssl_ocsp.is_some() { ocsp_addrs = ssl::ocsp_responder_addrs(l.ssl_ocsp_responder.as_deref(), self.host)? }
        }
        let client_ca = l.ssl_client_certificate.as_ref().filter(|_| l.ssl_verify_client > 0);
        let trust: Vec<&Path> = [l.ssl_trusted_certificate.as_ref(), client_ca].into_iter().flatten().map(PathBuf::as_path).collect();
        if let Some(error) = bad_variable.as_ref().filter(|_| !since("1.21")) {
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Refused { error: error.clone() })));
        }
        if let Some((list, at)) = l.ssl_ciphers.as_ref().filter(|_| !l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            match self.analysis.then(|| crate::tls_names::unimplemented_ciphers(list, l.ssl_protocols)).flatten() {
                Some(e) => self.note(at, e),
                None => self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Ciphers { list: list.clone(), protocols: l.ssl_protocols, at: at.clone() }))),
            }
        }
        if let Some(error) = bad_variable.as_ref().filter(|_| since("1.21")) {
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Refused { error: error.clone() })));
        }
        if let Some(Err(e)) = l.ssl_ecdh_curve.as_deref().filter(|_| self.analysis && !self.loading && missing_ca.is_none() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake)).map(crate::tls_names::server_curves) {
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Refused { error: e })));
        }
        if l.ssl_ech_file && missing_ca.is_none() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) { self.obsolete.push(ssl::ECH_IGNORED.into()) }
        let sessions = &l.ssl_sessions;
        if sessions.early_data && sessions.tickets && !l.ssl_session_ticket_key.is_empty() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            let what = "\"ssl_session_ticket_key\" with \"ssl_early_data on\" is not implemented by twinx".to_string();
            let at = block.iter().rev().find(|d| d.name == "ssl_early_data" || d.name == "ssl_session_ticket_key").map_or(at, |d| d.at.as_str());
            if self.analysis { self.note(at, what) } else { return Err(format!("{what} in {at}")) }
        }
        let options = ssl::ServerOptions { verify: l.ssl_verify_client > 0, sessions: l.ssl_sessions.clone(), compress: l.ssl_certificate_compression, ciphers: l.ssl_ciphers.as_ref().map(|c| c.0.clone()), protocols: l.ssl_protocols, prefer: l.ssl_prefer_server_ciphers, curves: l.ssl_ecdh_curve.clone(), crl: l.ssl_crl.clone(), depth: l.ssl_verify_depth, ocsp: l.ssl_ocsp.map(|leaf| crate::tls::Ocsp { leaf, responder: l.ssl_ocsp_responder.clone(), addrs: ocsp_addrs, cache: l.ssl_ocsp_cache.clone() }), ticket_keys: l.ssl_session_ticket_key.clone(), stapling: l.ssl_stapling.then(|| crate::tls::Stapling { verify: l.ssl_stapling_verify, responder: l.ssl_stapling_responder.clone(), file: l.ssl_stapling_file.clone() }), client_ca: l.ssl_client_certificate.clone() };
        let strict = !l.ssl_certificate.is_empty() || l.ssl_reject_handshake;
        let stapling_conflict = (strict && missing_ca.is_none() && l.ssl_stapling && l.ssl_certificate_compression).then(|| ssl::Load::Refused { error: "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"".into() });
        let mut options = options;
        if stapling_conflict.is_some() { options.stapling = None }
        if self.analysis && !self.loading {
            let commanded = crate::tls_names::checked_conf_commands("ssl_conf_command", &l.ssl_conf_command, &mut { l.ssl_protocols });
            if let Err(e) = &commanded { if strict && missing_ca.is_none() && bad_variable.is_none() { return Err(e.clone()) } }
            use crate::tls_files::Kind;
            let given = |name: &str| block.iter().rfind(|d| d.name == name).map_or(at, |d| d.at.as_str()).to_string();
            let mut files = Vec::new();
            if !l.ssl_certificate.iter().chain(&l.ssl_certificate_key).any(|f| f.to_string_lossy().contains('$')) {
                for (cert, key) in l.ssl_certificate.iter().zip(&l.ssl_certificate_key) {
                    files.extend([(Kind::Certificate, cert.clone(), given("ssl_certificate")), (Kind::Key, key.clone(), given("ssl_certificate_key"))]);
                }
            }
            if let Some(e) = missing_ca {
                if !files.is_empty() {
                    let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files: std::mem::take(&mut files), passwords: l.ssl_password_file.clone(), stapling: None };
                    self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::TlsFiles(load)));
                }
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(ssl::Load::Refused { error: e.into() })));
            } else if strict {
                let cas = [(Kind::Client, client_ca), (Kind::Trusted, l.ssl_trusted_certificate.as_ref()), (Kind::Crl, l.ssl_crl.as_ref())];
                files.extend(cas.into_iter().filter_map(|(kind, path)| path.map(|p| (kind, p.clone(), given(kind.directive())))));
                files.extend(l.ssl_dhparam.iter().map(|f| (Kind::Dhparam, f.clone(), given("ssl_dhparam"))));
                files.extend(l.ssl_session_ticket_key.iter().map(|f| (Kind::TicketKey, f.clone(), self.block_end.clone())));
                files.extend(l.ssl_stapling_file.iter().filter(|_| l.ssl_stapling && stapling_conflict.is_none()).map(|f| (Kind::Stapling, f.clone(), given("ssl_stapling_file"))));
                files.extend(commanded.iter().flat_map(|c| &c.files[0]).filter(|f| !f.to_string_lossy().contains('$')).map(|f| (Kind::ConfCertificate, f.clone(), given("ssl_conf_command"))));
                files.extend(commanded.iter().flat_map(|c| &c.files[1]).filter(|f| !f.to_string_lossy().contains('$')).map(|f| (Kind::ConfPrivateKey, f.clone(), given("ssl_conf_command"))));
                files.extend(crate::tls_files::conf_ca_files(&l.ssl_conf_command, &given("ssl_conf_command")));
            }
            if !self.host.files().complete() && !files.is_empty() {
                let stapling = (l.ssl_stapling && l.ssl_stapling_file.is_none() && strict && missing_ca.is_none() && stapling_conflict.is_none()).then(|| l.ssl_stapling_responder.clone());
                let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files, passwords: l.ssl_password_file.clone(), stapling };
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::TlsFiles(load)));
            }
        } else {
            let files: Vec<(PathBuf, PathBuf)> = l.ssl_certificate.iter().zip(&l.ssl_certificate_key).map(|(cert, key)| (cert.clone(), key.clone())).collect();
            let load = ssl::ServerLoad { passwords: l.ssl_password_file.clone(), named: Some(self.conf_prefix().to_path_buf()), trust: trust.iter().map(|p| p.to_path_buf()).collect(), options, files };
            let load = ssl::Load::Server { load: Box::new(load), commands: l.ssl_conf_command.clone(), strict, dhparam: l.ssl_dhparam.clone().filter(|_| strict), cache: l.ssl_certificate_cache_id };
            self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(load)));
        }
        if let Some(refused) = stapling_conflict { self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::Tls(refused))) }
        let level = s.level.clone();
        s.children = self.locations(block, None, &level, &mut s.locations)?;
        s.named = s.locations.iter().any(|l| matches!(l.kind, Match::Named));
        self.obsolete.extend(implicit_warning);
        let names = s.names.clone();
        for level in std::iter::once(&mut s.level).chain(s.locations.iter_mut().map(|l| &mut l.level)) {
            referers_of_names(level, &names);
        }
        Ok(s)
    }

    pub fn locations(&mut self, block: &[Directive], around: Option<(Kind, &str)>, parent: &ReadLevel, out: &mut Vec<ReadLocation>) -> Result<crate::route::Children, String> {
        let mut children = Vec::new();
        for d in block.iter().filter(|d| d.name == "location") {
            let mut level = ReadLevel { proxy_id: None, pass_facts: None, grpc: false, scgi: false, fastcgi_id: None, memcached_id: None, stub_status: false, empty_gif: false, mp4: false, flv: false, try_files: None, script: Vec::new(), limit_except: None, ..parent.clone() };
            let inner = d.block.as_deref().unwrap_or_default();
            let (mut kind, path) = location(&d.args).map_err(|e| crate::units::at(d, e))?;
            if let Match::Predicate(t) = &mut kind { *t = crate::template::Template(vec![Part::Var(crate::vars::indexed_in(&self.names, &path[1..]).map_err(|e| if e.starts_with("unknown ") { e } else { crate::units::at(d, e) })?)]); }
            nested(&kind, &path, around).map_err(|e| crate::units::at(d, e))?;
            self.location = path.clone();
            self.location_named = matches!(kind, Match::Named);
            self.location_no_uri = matches!(kind, Match::Regex(_) | Match::Named | Match::Predicate(_));
            self.level(inner, LOC, &mut level)?;
            let passes = level.pass_facts.is_some() || level.fastcgi_id.is_some() || level.memcached_id.is_some();
            let auto_redirect = passes && path.ends_with('/') && !matches!(kind, Match::Regex(_));
            if inner.iter().any(|d| d.name == "alias") { level.alias_len = (!matches!(kind, Match::Regex(_) | Match::Predicate(_))).then_some(path.len()); }
            let name = path.clone();
            let around = match &kind { Match::Exact => Kind::Exact, Match::Named => Kind::Named, Match::Regex(_) => Kind::Regex, Match::Predicate(_) => Kind::Predicate, _ => Kind::Prefix };
            let index = out.len();
            out.push(ReadLocation { kind, path, level: level.clone(), auto_redirect, children: Default::default(), at: d.at.clone(), args: d.args.clone() });
            out[index].children = self.locations(inner, Some((around, &name)), &level, out)?;
            children.push(index);
        }
        Ok(crate::route::Children::new(out, children))
    }

    pub fn level(&mut self, block: &[Directive], ctx: u16, level: &mut ReadLevel) -> Result<(), String> {
        if self.analysis { level.take_skipped(block, &self.skips) }
        let joined: HashMap<usize, Directive> = block.iter().enumerate().filter_map(|(i, d)| Some((i, joined(&block[..i], d)?))).collect();
        let mut limit = None;
        let mut p = Pending::default();
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            duplicate_values(&block[..i], d, &mut self.obsolete);
            let j = joined.get(&i).unwrap_or(d);
            if self.analysis && !self.loading {
                let named = |name: &str| conf_command_file(name);
                let file = if d.name.ends_with("ssl_conf_command") { d.args.get(1).filter(|_| named(&d.args[0]) && (self.host.files().complete() || crate::tls_names::conf_ca_file(&d.args[0]).is_none() && !(d.name == "ssl_conf_command" && ctx & (HTTP | SRV) != 0 && (d.args[0].eq_ignore_ascii_case("Certificate") || d.args[0].eq_ignore_ascii_case("PrivateKey"))))) } else { d.args.first().filter(|_| TLS_FILES.contains(&d.name.as_str()) && !d.name.ends_with("_password_file") && (self.host.files().complete() || !(ctx & (HTTP | SRV) != 0 && matches!(d.name.as_str(), "ssl_certificate" | "ssl_certificate_key" | "ssl_password_file" | "ssl_session_ticket_key" | "ssl_dhparam" | "ssl_stapling_file") || ssl::ssl_to(&d.name).is_some()))) };
                if let Some(file) = file.filter(|f| !f.contains('$') && !(f.is_empty() && matches!(d.name.as_str(), "ssl_trusted_certificate" | "ssl_client_certificate" | "ssl_crl" | "ssl_dhparam" | "ssl_stapling_file"))) { self.note(&d.at, format!("{} \"{}\" not loaded", d.name, crate::tls::shown(file.as_ref()))) }
            }
            let at = |e: String| crate::units::at(d, e);
            if self.ssl_directive(block, i, j, ctx, level, &mut p)? || self.proxy_directive(block, i, j, ctx, level, &mut p)? || self.backends_directive(block, i, j, ctx, level, &mut p)? || self.cache_directive(block, i, j, ctx, level, &mut p)? || self.rewrite_directive(block, i, j, ctx, level, &mut p)? || self.location_directive(block, i, j, ctx, level, &mut p)? || self.access_directive(block, i, j, ctx, level, &mut p)? || self.log_directive(block, i, j, ctx, level, &mut p)? || self.gzip_directive(block, i, j, ctx, level, &mut p)? || self.http2_directive(block, i, j, ctx, level, &mut p)? || self.quic_directive(block, i, j, ctx, level, &mut p)? || self.ssi_directive(block, i, j, ctx, level, &mut p)? || self.filter_directive(block, i, j, ctx, level, &mut p)? || self.charset_directive(block, i, j, ctx, level, &mut p)? || self.dav_directive(block, i, j, ctx, level, &mut p)? || self.mirror_directive(block, i, j, ctx, level, &mut p)? || self.media_directive(block, i, j, ctx, level, &mut p)? || self.http_directive(block, i, j, ctx, level, &mut p)? { continue; }
            match d.name.as_str() {
                "limit_except" => {
                    const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "MKCOL", "COPY", "MOVE", "OPTIONS", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK", "PATCH"];
                    let mut methods = d.args.iter().map(|a| METHODS.iter().find(|m| m.eq_ignore_ascii_case(a)).map(|m| m.to_string()).ok_or_else(|| at(format!("invalid method \"{a}\"")))).collect::<Result<Vec<_>, _>>()?;
                    if methods.iter().any(|m| m == "GET") { methods.push("HEAD".to_string()); }
                    limit = Some((methods, d));
                }
                _ => {}
            }
        }
        let Pending { certs, commands, ticket_keys, proxy_headers, grpc_headers, uwsgi_params, scgi_params, fastcgi_params, catch_stderr, hidden, passed, fastcgi_hidden, fastcgi_passed, grpc_hidden, grpc_passed, scgi_hidden, scgi_passed, uwsgi_hidden, uwsgi_passed, cookies, flags, redirects, own_proxy, own_tls, pages, types, ifs, auth_sets, real_from, access, secure_link, headers, trailers, mirrors, browser, subs, disables, .. } = p;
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
            let mut secure_link = secure_link;
            if let [variable, md5, Some(d)] = secure_link && (variable.is_some() || md5.is_some()) {
                if ctx != HTTP { return Err(self.at_http_end("\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\"".into(), &d.at)); }
                secure_link[2] = None;
            }
            let [variable, md5, secret] = secure_link.map(|d| d.map(|d| &d.args[0]));
            let template = |t: Option<&String>| t.map(|t| self.template(t)).transpose();
            let around = level.secure_link.take().map(|l| (*l).clone()).unwrap_or_default();
            level.secure_link = Some(Arc::new(match secret {
                Some(secret) => crate::secure_link::SecureLink { secret: Some(crate::vars::bytes(secret)), ..Default::default() },
                None => crate::secure_link::SecureLink { variable: template(variable)?.or(around.variable), md5: template(md5)?.or(around.md5), secret: None },
            }));
        }
        if let Some(flags) = flags { level.proxy_cookie_flags = flags; }
        if let Some(redirects) = redirects { level.proxy_redirect = redirects; }
        let ssl = level.pass_facts.as_ref().is_some_and(|p| p.ssl || p.variable && !level.scgi);
        let used = [ssl && !level.grpc && !level.uwsgi, ssl && level.grpc, ssl && level.uwsgi];
        for (module, name) in ["proxy", "grpc", "uwsgi"].into_iter().enumerate().filter(|m| own_tls[m.0] || used[m.0]) {
            self.ssl_to_tls([&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl][module], used[module], name, own_tls[module]);
        }
        if level.proxy_redirect.as_ref().is_some_and(Vec::is_empty) && own_proxy {
            level.proxy_redirect = level.pass_facts.as_ref().zip(level.proxy_pass.as_ref()).and_then(|(p, written)| self.default_redirect(p, &written.value)).map(|r| vec![r]).or(Some(Vec::new()));
        }
        for (i, d) in ifs {
            let mut inner = ReadLevel { try_files: None, script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), if ctx == SRV { SIF } else { LIF }, &mut inner)?;
            if let ReadOp::If(_, body, to, _) = &mut level.script[i] { (*body, *to) = (std::mem::take(&mut inner.script), Arc::new(inner)); }
        }
        if let Some((methods, d)) = limit {
            let mut inner = ReadLevel { try_files: None, script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), LMT, &mut inner)?;
            level.limit_except = Some((methods, Arc::new(inner), Written { value: d.args.join(" "), at: d.at.clone() }));
        }
        Ok(())
    }
}

fn referers_of_names(level: &mut ReadLevel, names: &[crate::server_name::ServerName]) {
    let Some(referers) = level.referers.as_mut().filter(|r| r.server_names || r.outer_name_regexes) else { return };
    Arc::make_mut(referers).add_server_names(names);
    for op in &mut level.script {
        if let ReadOp::If(_, _, inner, _) = op { referers_of_names(Arc::make_mut(inner), names) }
    }
    if let Some((_, inner, _)) = &mut level.limit_except { referers_of_names(Arc::make_mut(inner), names) }
}

#[cfg(test)]
mod tests {
    use super::ReadOp;
    use crate::route::limited;
    use std::path::Path;

    #[test]
    fn limit_except_does_not_take_the_try_files_of_its_location() {
        let text = "events { }\nhttp {\nserver {\nroot /r;\ntry_files /s =404;\nlocation /a/ {\nlimit_except GET { }\ntry_files /none =418;\nlocation /a/b/ {\ntry_files /b =404;\nlimit_except POST { deny all; }\n}\n}\n}\n}";
        for minor in ["1.18", "1.31"] {
            crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
                let main = crate::config::parse(text, Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
                let read = crate::conf::read(&main, Path::new("/p"), &crate::conf::tests::Literals, None).unwrap_or_else(|r| panic!("{}", r.error));
                assert_eq!(read.error, Ok(()));
                let server = &read.config.servers[0];
                assert_eq!(server.level.try_files.as_ref().unwrap().at, "t:5");
                for (path, taken, at) in [("/a/", "POST", "t:8"), ("/a/b/", "GET", "t:10")] {
                    let level = &server.locations.iter().find(|l| l.path == path).unwrap().level;
                    let inner = limited(level, taken).unwrap();
                    assert_eq!(level.try_files.as_ref().unwrap().at, at, "{minor} {path}");
                    assert!(inner.try_files.is_none(), "{minor} {path}");
                    assert_eq!(inner.root_written.as_ref().unwrap().1.at, "t:4", "{minor} {path}");
                }
            });
        }
    }

    #[test]
    fn an_if_does_not_take_the_try_files_around_it() {
        let text = "events { }\nhttp {\nserver {\nroot /r;\ntry_files /s =404;\nif ($arg_s) { }\nlocation /a/ {\nif ($arg_a) { }\nif ($arg_b) { proxy_pass http://127.0.0.1:81; }\ntry_files /none =418;\n}\n}\n}";
        for minor in ["1.18", "1.31"] {
            crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
                let main = crate::config::parse(text, Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
                let read = crate::conf::read(&main, Path::new("/p"), &crate::conf::tests::Literals, None).unwrap_or_else(|r| panic!("{}", r.error));
                assert_eq!(read.error, Ok(()));
                let server = &read.config.servers[0];
                let location = &server.locations.iter().find(|l| l.path == "/a/").unwrap().level;
                for (level, at, ifs) in [(&server.level, "t:5", 1), (location, "t:10", 2)] {
                    assert_eq!(level.try_files.as_ref().unwrap().at, at, "{minor}");
                    let inner: Vec<_> = level.script.iter().filter_map(|op| match op { ReadOp::If(_, _, to, _) => Some(to), _ => None }).collect();
                    assert_eq!(inner.len(), ifs, "{minor}");
                    for to in inner {
                        assert!(to.try_files.is_none(), "{minor} {at}");
                        assert_eq!(to.root_written.as_ref().unwrap().1.at, "t:4", "{minor} {at}");
                    }
                }
            });
        }
    }
}
