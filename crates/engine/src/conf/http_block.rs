use super::*;

impl Builder<'_> {
    pub fn http(&mut self, block: &[Directive], end: &str, error_log_id: Option<usize>) -> Result<Vec<ReadServer>, String> {
        self.before_http = self.journal.len();
        let (temp, proxy_temp, fastcgi_temp, scgi_temp, uwsgi_temp) = (self.prefixed(&self.default_temp("client_body")), self.prefixed(&self.default_temp("proxy")), self.prefixed(&self.default_temp("fastcgi")), self.prefixed(&self.default_temp("scgi")), self.prefixed(&self.default_temp("uwsgi")));
        let mut ssl = ReadSslTo { session_reuse: true, verify_depth: 1, protocols: crate::tls_names::default_protocols(), ..ReadSslTo::default() };
        self.ssl_to_tls(&mut ssl, true, "proxy", true);
        let mut level = ReadLevel { root: self.prefixed("html"), proxy_temp_path: proxy_temp, index: vec![self.template("index.html")?], body_temp_path: temp, proxy_ssl: ssl.clone(), grpc_ssl: ssl.clone(), uwsgi_ssl: ssl, fastcgi_temp_path: fastcgi_temp, scgi_temp_path: scgi_temp, uwsgi_temp_path: uwsgi_temp, error_log_id, ..ReadLevel::nginx() };
        let (mut hashes, mut stickies) = (Vec::new(), Vec::new());
        let (mut upstream_zones, mut remembering): (HashMap<String, u64>, Vec<(String, String)>) = (HashMap::new(), Vec::new());
        let http = block;
        for (nth, d) in block.iter().filter(|d| d.name == "upstream").enumerate() {
            self.check(d, HTTP)?;
            let block = d.block.as_deref().unwrap_or_default();
            if self.upstream_names.contains_key(&d.args[0].to_ascii_lowercase()) { return Err(format!("duplicate upstream \"{}\" in {}", d.args[0], d.at)); }
            block.iter().enumerate().try_for_each(|(i, s)| self.check(s, UPS).and_then(|()| once(&block[..i], s)))?;
            for s in block.iter().filter(|s| s.name == "resolver" || s.name == "resolver_timeout") {
                if s.name == "resolver" { self.resolver_noting(&s.args, &s.at).map_err(|e| crate::units::at(s, e))?; } else { millis(&s.args[0]).map_err(|e| crate::units::at(s, e))?; }
            }
            self.obsolete.extend(super::upstream::balancing_redefined(block, false));
            let mut notes = self.notes();
            let plain = http_upstream(self.host, d, &mut notes, self.names_noted());
            self.keep(notes);
            let mut plain = plain?;
            if let Some((what, at)) = super::upstream::serverless(&plain, d).filter(|_| self.analysis) {
                if self.block_read(&[], Context::HttpUpstream, nth) { return Err(format!("{what} in {at}")) }
                self.note(at, what)
            }
            let (zones, sticky, hash) = (plain.zones.clone(), plain.sticky.clone(), plain.hash.clone());
            for (zone, size, at) in zones {
                let declared = upstream_zones.entry(zone.clone()).or_insert(size);
                if *declared == 0 { *declared = size }
                if size != 0 && *declared != size { return Err(format!("the size {size} of shared memory zone \"{zone}\" conflicts with already declared size {declared} in {at}")) }
            }
            if block.iter().any(|z| z.name == "zone") { self.record_upstream(super::upstream::Load::Zone { group: d.args[0].clone(), at: d.at.clone() }) }
            if !plain.resolving.is_empty() {
                http.iter().filter(|r| ["resolver", "resolver_timeout"].contains(&r.name.as_str())).try_for_each(|r| self.check(r, HTTP))?;
                let Some(zone) = block.iter().rfind(|z| z.name == "zone") else { return Err(format!("resolving names at run time requires upstream \"{}\" in {} to be in shared memory", d.args[0], d.at)) };
                let resolver = block.iter().rfind(|r| r.name == "resolver").or_else(|| http.iter().rfind(|r| r.name == "resolver")).filter(|r| r.args != ["off"]);
                let timeout = block.iter().rfind(|r| r.name == "resolver_timeout").or_else(|| http.iter().rfind(|r| r.name == "resolver_timeout"));
                let timeout = timeout.map_or(Ok(Duration::from_secs(30)), |t| millis(&t.args[0]).map_err(|m| crate::units::at(t, m)))?;
                let Some(resolver) = resolver else { return Err(format!("no resolver defined to resolve names at run time in upstream \"{}\" in {}", d.args[0], d.at)) };
                plain.resolver = Some((self.resolver(resolver).map_err(|m| crate::units::at(resolver, m))?, timeout));
                remembering.push((d.args[0].clone(), zone.args[0].clone()));
            }
            if let Some((_, again)) = sticky.get(1) { return Err(format!("\"sticky\" directive is duplicate in {again}")) }
            for (args, at) in sticky {
                if !["route", "cookie", "learn"].contains(&args[0].as_str()) { return Err(format!("unknown parameter \"{}\" in {at}", args[0])) }
                stickies.push((d.args[0].clone(), args, at));
            }
            for (args, at, used) in hash {
                if let Some(a) = args.get(1).filter(|a| *a != "consistent") { return Err(format!("invalid parameter \"{a}\" in {at}")) }
                hashes.push((d.args[0].clone(), args, at, used));
            }
            self.upstream_names.insert(d.args[0].to_ascii_lowercase(), d.args[0].clone());
            self.upstreams.insert(d.args[0].clone(), plain);
        }
        for (name, _) in upstream_zones.iter().filter(|(_, size)| **size == 0) { self.zero_zone(name) }
        for (group, zone) in remembering {
            let size = upstream_zones[&zone];
            self.record_upstream(super::upstream::Load::Resolve { group, zone, size });
        }
        fn walk<'a>(block: &'a [Directive], out: &mut Vec<&'a Directive>) { for d in block { out.push(d); walk(d.block.as_deref().unwrap_or_default(), out) } }
        let mut order = Vec::new();
        walk(block, &mut order);
        let clash = self.cache_path_clash(&order);
        let clashes = |d: &Directive| clash.as_ref().filter(|c| c.0 == std::ptr::from_ref(d) as usize);
        let mut declared: HashMap<&str, &str> = HashMap::new();
        for u in &order {
            if clashes(u).is_some() { break }
            let tag = cache_tag(&u.name);
            let name = match u.name.strip_prefix(tag).filter(|_| !tag.is_empty()) {
                Some("_cache_path") => u.args.iter().find_map(|a| a.strip_prefix("keys_zone=")).and_then(|z| z.split(':').next()),
                Some("_cache") => u.args.first().map(String::as_str).filter(|a| *a != "off" && self.template(a).is_ok_and(|t| t.fixed().is_some())),
                _ => None,
            };
            if let Some(name) = name.filter(|n| *declared.entry(*n).or_insert(tag) != tag) { return Err(format!("the shared memory zone \"{name}\" is already declared for a different use in {}", u.at)); }
        }
        for d in block.iter().filter(|d| ["proxy_cache_path", "fastcgi_cache_path", "scgi_cache_path", "uwsgi_cache_path"].contains(&d.name.as_str())) {
            self.check(d, HTTP)?;
            let ((name, size), levels, inactive, limits, manager) = cache_path(self.host, &d.args[1..]).map_err(|e| crate::units::at(d, e))?;
            let path = self.prefixed(d.args[0].strip_suffix('/').unwrap_or(&d.args[0]));
            if let Some((_, e)) = clashes(d) { return Err(e.clone()) }
            let tag = cache_tag(&d.name);
            if self.zones.get(&name).is_some_and(|z| z.tag != tag) { return Err(format!("the shared memory zone \"{name}\" is already declared for a different use in {}", d.at)); }
            if self.zones.contains_key(&name) { return Err(format!("duplicate zone \"{name}\" in {}", d.at)); }
            self.temp_paths.push((self.compared_path(&d.args[0]), None, Some(d.at.clone())));
            self.record_cache_zone(name.clone(), size);
            self.zones.insert(name, super::cache::CacheZonePlain { path, levels, size, inactive, limits, manager, tag });
        }
        let names = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten()).filter(|d| d.name == "server_name");
        for found in names.flat_map(|d| d.args.iter()).filter(|n| n.starts_with('~')).filter_map(|n| server_name(n).ok()) { regex_captures(&mut self.names, &found) }
        fn declare(block: &[Directive], set: &mut Vec<String>, names: &mut crate::vars::Names) {
            const REGEXES: &[&str] = &["location", "if", "rewrite", "proxy_redirect", "proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags"];
            for d in block {
                if let Some(name) = d.args.first().and_then(|a| a.strip_prefix('$')).filter(|_| d.name == "set" || d.name == "auth_request_set") {
                    if d.name == "set" { crate::vars::add_set(set, &names.user, &names.captures, name); }
                    crate::vars::add_user(&mut names.user, name);
                }
                if REGEXES.contains(&d.name.as_str()) { d.args.iter().flat_map(|a| capture_names(a)).for_each(|n| crate::vars::add_user(&mut names.user, n)); }
                if d.name == "map" { d.block.iter().flatten().filter(|e| e.name.starts_with('~')).flat_map(|e| capture_names(&e.name)).for_each(|n| crate::vars::add_user(&mut names.user, n)); }
                declare(d.block.as_deref().unwrap_or_default(), set, names);
            }
        }
        block.iter().filter(|d| d.name.starts_with("geoip_") || ["geo", "map", "split_clients"].contains(&d.name.as_str())).try_for_each(|d| self.check(d, HTTP))?;
        let mut notes = self.notes();
        let geoip = crate::geoip::parse(self.host.files(), block, &mut notes, &mut self.obsolete);
        self.keep(notes);
        self.geoip = Some(geoip?);
        let defined = block.iter().filter_map(|d| match d.name.as_str() { "geo" => d.args.last(), "map" | "split_clients" => d.args.get(1), _ => None }.and_then(|a| a.strip_prefix('$')).map(|n| (n.to_ascii_lowercase(), if d.name == "geo" { "geo" } else if d.name == "map" { "map" } else { "split_clients" })));
        self.names.defined = defined.collect();
        let mut geos = Vec::new();
        for d in block.iter().filter(|d| d.name == "geo") {
            let (name, geo) = crate::geo::parse_in(&d.args, d.block.as_deref().unwrap_or_default(), &d.at, false, &mut self.obsolete)?;
            geos.push((d, crate::geo::declare(&mut self.names.geos, name, geo)));
        }
        declare(block, &mut self.set, &mut self.names);
        let splits = crate::split::declare(&mut self.names, block)?;
        crate::map::declare(&mut self.names, block)?;
        crate::split::define(&self.names, splits)?;
        geos.into_iter().try_for_each(|(d, geo)| crate::geo::define(&self.names, &geo, &d.args, &d.at))?;
        let mut learned: Vec<(String, String)> = Vec::new();
        for (name, args, at) in stickies {
            let Some(up) = self.upstreams.get_mut(&name) else { continue };
            super::upstream::apply_sticky(self.host, up, &self.names, &args, &at)?;
            let Some(learn) = up.sticky_learn.as_ref().filter(|_| args[0] == "learn") else { continue };
            if let Some(other) = learned.iter().find(|(_, zone)| *zone == learn.zone.0).map(|u| &u.0) { return Err(format!("sticky zone \"{}\" is already used in upstream \"{other}\" in {at}", learn.zone.0)) }
            learned.push((name.clone(), learn.zone.0.clone()));
            self.record_upstream(super::upstream::Load::Learn { group: name, at });
        }
        for (name, args, at, used) in hashes {
            let Some(up) = self.upstreams.get_mut(&name) else { continue };
            super::upstream::apply_hash(self.host, up, &self.names, &args, &at, used)?;
        }
        block.iter().filter(|d| ["limit_req_zone", "limit_conn_zone"].contains(&d.name.as_str())).try_for_each(|d| self.check(d, HTTP))?;
        let min = 8 * self.host.page_size();
        if let Some((d, e)) = crate::limit::different_use(block, &self.names, min) {
            if !["ssl_session_cache", "ssl_ocsp_cache"].contains(&d.name.as_str()) { return Err(e) }
            self.zone_clash = Some((std::ptr::from_ref(d) as usize, e));
        }
        let names = std::mem::take(&mut self.names);
        let req = crate::limit::declare_plain(block, &names, min, &mut self.record_limit_zone());
        let conn = if req.is_ok() { crate::limit::declare_conn_plain(block, &names, min, &mut self.record_limit_zone()) } else { Ok(Vec::new()) };
        self.names = names;
        (self.limit_zones, self.conn_zones) = (req?, conn?);
        self.pass_ports(block);
        self.level(block, HTTP, &mut level)?;
        self.later = Later::of(block);
        self.ssl_on_in_http = ssl::ssl_on(ssl::last_ssl(block));
        let all_read = self.all_read(&[Context::Http, Context::HttpServer]);
        let servers = block.iter().enumerate().filter(|(_, d)| d.name == "server").enumerate();
        let servers: Vec<ReadServer> = servers.map(|(nth, (i, d))| { self.later.after = i; self.server(d.block.as_deref().unwrap_or_default(), &level, &d.at, &d.end, nth).map(|s| ReadServer { at: d.at.clone(), ..s }) }).collect::<Result<_, _>>().map_err(|e: String| if all_read && ssl::is_keyless(&e) { crate::unknown_variable::certificate_error(block, end).unwrap_or(e) } else { e })?;
        self.later = Later::default();
        if let Some(e) = &self.sheet { return Err(e.clone()) }
        let analysis = self.analysis;
        let wrapped = self.partial.contains(&Context::Http);
        let http_end = (!wrapped).then_some(end);
        let at_end = |e: String| if wrapped { e } else { format!("{e} in {end}") };
        if servers.iter().any(|s| s.level.large_header_buffers.1 < s.level.connection_pool) { self.failed_at_http_end = true; return Err(at_end("the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\"".into())) }
        if let Some(e) = self.pass_ports.missing.take() { self.failed_at_http_end = true; return Err(e) }
        if let Err(e) = ssl::ssl_on_certified(self, block, &servers, end) { self.failed_at_http_end = true; return Err(e) }
        if analysis {
            let mut inherited = false;
            for (s, d) in servers.iter().zip(block.iter().filter(|d| d.name == "server")) {
                let certs = &s.level.ssl_certificate;
                if let Some(cert) = certs.last().filter(|_| s.level.ssl_certificate_key.len() < certs.len()) { ssl::note_keyless(self, [block, d.block.as_deref().unwrap_or_default()], (certs.len() - 1, cert.as_path()), &mut inherited) }
            }
        }
        certified(self, block, &servers)?;
        let tls: HashSet<&Socket> = servers.iter().flat_map(|s| &s.ssl).collect();
        servers.iter().filter(|s| s.listen.iter().any(|a| tls.contains(a))).try_for_each(|s| small_ssl_buffer(self, &s.level))?;
        let given = |block: &[Directive], name: &str| block.iter().any(|d| d.name == name);
        let default = |name| !given(block, name) && block.iter().any(|d| d.name == "server" && !given(d.block.as_deref().unwrap_or_default(), name));
        if default("client_body_temp_path") { self.default_temp_path("client_body", http_end)?; }
        for module in ["proxy", "fastcgi", "uwsgi", "scgi"] {
            let path = format!("{module}_temp_path");
            for (s, d) in servers.iter().zip(block.iter().filter(|d| d.name == "server")) {
                level_buffers(module, &s.level).map_err(|e| { self.failed_at_http_end = true; at_end(e) })?;
                if !given(block, &path) && !given(d.block.as_deref().unwrap_or_default(), &path) { self.default_temp_path(module, http_end)?; }
                s.locations.iter().try_for_each(|l| level_buffers(module, &l.level)).map_err(|e| { self.failed_at_http_end = true; at_end(e) })?;
            }
        }
        block.iter().filter(|d| d.name == "server").try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))?;
        if let Some(e) = crate::charset::without_map(block, &level.charset_maps).filter(|_| self.all_read(&[Context::Http, Context::HttpServer, Context::HttpLocation])) { self.failed_at_http_end = true; return Err(e) }
        self.default_access_log(&servers);
        Ok(servers)
    }
}

fn level_buffers(module: &str, l: &ReadLevel) -> Result<(), String> {
    let (sizes, limits) = match module {
        "proxy" => ((l.proxy_buffer_size, l.proxy_buffers), (l.proxy_busy_buffers_size, l.proxy_temp_file_write_size, l.proxy_max_temp_file_size)),
        "fastcgi" => ((l.fastcgi_buffer_size, l.fastcgi_buffers), (l.fastcgi_busy_buffers_size, l.fastcgi_temp_file_write_size, l.fastcgi_max_temp_file_size)),
        "uwsgi" => ((l.uwsgi_buffer_size, l.uwsgi_buffers), (l.uwsgi_busy_buffers_size, l.uwsgi_temp_file_write_size, l.uwsgi_max_temp_file_size)),
        _ => ((l.scgi_buffer_size, l.scgi_buffers), (l.scgi_busy_buffers_size, l.scgi_temp_file_write_size, l.scgi_max_temp_file_size)),
    };
    check_buffers(module, sizes, limits)
}

pub fn cache_tag(name: &str) -> &'static str {
    ["proxy", "fastcgi", "scgi", "uwsgi"].into_iter().find(|t| name.strip_prefix(t).is_some_and(|r| r.starts_with('_'))).unwrap_or("")
}
