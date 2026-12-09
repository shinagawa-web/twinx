use super::*;

impl Builder<'_> {
    pub(super) fn http(&mut self, block: &[Directive]) -> Result<Vec<Server>, String> {
        let (temp, proxy_temp, fastcgi_temp, scgi_temp, uwsgi_temp) = (self.path("client_body_temp"), self.path("proxy_temp"), self.path("fastcgi_temp"), self.path("scgi_temp"), self.path("uwsgi_temp"));
        let mut ssl = SslTo { session_reuse: true, verify_depth: 1, protocols: [true, true], ..SslTo::default() };
        self.ssl_to_tls(&mut ssl, true, "proxy", true)?;
        let mut level = Level { error_log: self.errors.clone(), root: self.path("html"), proxy_temp_path: proxy_temp, index: vec![self.template("index.html")?], body_temp_path: temp, proxy_ssl: ssl.clone(), grpc_ssl: ssl.clone(), uwsgi_ssl: ssl, fastcgi_temp_path: fastcgi_temp, scgi_temp_path: scgi_temp, uwsgi_temp_path: uwsgi_temp, ..Level::nginx() };
        let (mut hashes, mut stickies) = (Vec::new(), Vec::new());
        let (mut upstream_zones, mut remembering): (HashMap<String, u64>, Vec<(String, String)>) = (HashMap::new(), Vec::new());
        let http = block;
        for d in block.iter().filter(|d| d.name == "upstream") {
            let block = d.block.as_deref().unwrap_or_default();
            if self.upstreams.keys().any(|u| u.eq_ignore_ascii_case(&d.args[0])) { return Err(format!("duplicate upstream \"{}\" in {}", d.args[0], d.at)); }
            block.iter().enumerate().try_for_each(|(i, s)| self.check(s, UPS).and_then(|()| once(&block[..i], s)))?;
            for s in block.iter().filter(|s| s.name == "resolver" || s.name == "resolver_timeout") {
                if s.name == "resolver" { Resolver::parse(&s.args, &s.at).map_err(|e| format!("{e} in {}", s.at))?; } else { millis(&s.args[0]).map_err(|e| format!("{e} in {}", s.at))?; }
            }
            let plain = http_upstream(self.host, d)?;
            let resolving_at = plain.resolving.first().map(|r| r.1.clone());
            let zones = plain.zones.clone();
            let mut upstream = plain.build();
            for (zone, size, at) in zones {
                let declared = upstream_zones.entry(zone.clone()).or_insert(size);
                if *declared == 0 { *declared = size }
                if size != 0 && *declared != size { return Err(format!("the size {size} of shared memory zone \"{zone}\" conflicts with already declared size {declared} in {at}")) }
            }
            if block.iter().any(|z| z.name == "zone") && !crate::config::analyzing() {
                let (load, at) = (upstream.sharing(), d.at.clone());
                self.record_shm()(Box::new(move || load().map_err(|m| format!("{m} in {at}"))));
            }
            if let Some(at) = resolving_at {
                let Some(zone) = block.iter().rfind(|z| z.name == "zone") else { return Err(format!("resolving names at run time requires upstream \"{}\" in {at} to be in shared memory", d.args[0])) };
                let resolver = block.iter().rfind(|r| r.name == "resolver").or_else(|| http.iter().rfind(|r| r.name == "resolver")).filter(|r| r.args != ["off"]);
                let timeout = block.iter().rfind(|r| r.name == "resolver_timeout").or_else(|| http.iter().rfind(|r| r.name == "resolver_timeout"));
                let timeout = timeout.map_or(Ok(Duration::from_secs(30)), |t| millis(&t.args[0]).map_err(|m| format!("{m} in {}", t.at)))?;
                let Some(resolver) = resolver else { return Err(format!("no resolver defined to resolve names at run time in upstream \"{}\" in {at}", d.args[0])) };
                upstream.resolver = Some((self.resolver(resolver).map_err(|m| format!("{m} in {}", resolver.at))?, timeout));
                remembering.push((d.args[0].clone(), zone.args[0].clone()));
            }
            let mut sticky = block.iter().filter(|st| st.name == "sticky");
            if let (Some(_), Some(again)) = (sticky.next(), sticky.next()) { return Err(format!("\"sticky\" directive is duplicate in {}", again.at)) }
            for st in block.iter().filter(|st| st.name == "sticky") {
                if !["route", "cookie", "learn"].contains(&st.args[0].as_str()) { return Err(format!("unknown parameter \"{}\" in {}", st.args[0], st.at)) }
                stickies.push((d.args[0].clone(), st));
            }
            let balancing = block.iter().rfind(|d| matches!(d.name.as_str(), "ip_hash" | "hash" | "least_conn" | "random"));
            for h in block.iter().filter(|h| h.name == "hash") {
                if let Some(a) = h.args.get(1).filter(|a| *a != "consistent") { return Err(format!("invalid parameter \"{a}\" in {}", h.at)) }
                hashes.push((d.args[0].clone(), h, balancing.is_some_and(|b| std::ptr::eq(b, h))));
            }
            self.upstreams.insert(d.args[0].clone(), Arc::new(upstream));
        }
        if let Some(name) = upstream_zones.iter().find(|(_, size)| **size == 0).map(|z| z.0) { return Err(format!("zero size shared memory zone \"{name}\"")) }
        for (name, zone) in remembering.into_iter().filter(|_| !crate::config::analyzing()) {
            let (slot, size) = (Arc::clone(&self.upstreams.get(&name).ok_or("an upstream is shared before it is read")?.memory), upstream_zones[&zone]);
            self.record_shm()(Box::new(move || {
                let _ = slot.set(crate::shm::zone(&format!("http upstream {zone}"), size).map_err(|m| format!("{m} for zone \"{zone}\""))?);
                Ok(())
            }));
        }
        let mut cache_paths: Vec<(PathBuf, String)> = Vec::new();
        for d in block.iter().filter(|d| ["proxy_cache_path", "fastcgi_cache_path", "scgi_cache_path", "uwsgi_cache_path"].contains(&d.name.as_str())) {
            self.check(d, HTTP)?;
            let ((name, size), levels, inactive, limits, manager) = cache_path(self.host, &d.args[1..]).map_err(|e| format!("{e} in {}", d.at))?;
            if self.zones.contains_key(&name) { return Err(format!("duplicate zone \"{name}\" in {}", d.at)); }
            let path = self.path(d.args[0].strip_suffix('/').unwrap_or(&d.args[0]));
            if let Some((_, first)) = cache_paths.iter().find(|p| p.0 == path) { return Err(format!("the same path name \"{}\" used in {first} and in {at} in {at}", path.display(), at = d.at)); }
            cache_paths.push((path.clone(), d.at.clone()));
            let zone = Arc::new(crate::cache::Zone::unshared(path, &levels, inactive, limits, manager));
            let (shared, named) = (Arc::clone(&zone), name.clone());
            self.record_zone(Box::new(move || shared.share(&named, size)));
            self.zones.insert(name, zone);
        }
        let names = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten()).filter(|d| d.name == "server_name");
        for found in names.flat_map(|d| d.args.iter()).filter(|n| n.starts_with('~')).filter_map(|n| server_name(n).ok()) { super::location::regex_captures(&mut self.names, &found) }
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
        crate::geoip::configure(&mut self.geoip, block)?;
        for d in block.iter().filter(|d| d.name == "geo") {
            let (name, geo) = crate::geo::parse_in(&self.names, &d.args, d.block.as_deref().unwrap_or_default(), &d.at, false)?;
            crate::geo::declare(&mut self.names.geos, name, geo);
        }
        declare(block, &mut self.set, &mut self.names);
        let splits = crate::split::declare(&mut self.names, block)?;
        crate::map::declare(&mut self.names, block)?;
        crate::split::define(&self.names, splits)?;
        let mut learned: Vec<(String, String)> = Vec::new();
        for (name, st) in stickies {
            let up = self.upstreams.get_mut(&name).and_then(Arc::get_mut).ok_or("an upstream is shared before it is read")?;
            if st.args[0] == "learn" {
                let learn = crate::upstream::Learn::parse(&self.names, &st.args[1..]).map_err(|e| format!("{e} in {}", st.at))?;
                if let Some(other) = learned.iter().find(|(_, zone)| *zone == learn.zone.0).map(|u| &u.0) { return Err(format!("sticky zone \"{}\" is already used in upstream \"{other}\" in {}", learn.zone.0, st.at)) }
                learned.push((name.clone(), learn.zone.0.clone()));
                let (slot, named, size, at) = (Arc::clone(&learn.memory), format!("http sticky {}", learn.zone.0), learn.zone.1, st.at.clone());
                up.sticky_learn = Some(Arc::new(learn));
                if !crate::config::analyzing() {
                    self.record_shm()(Box::new(move || {
                        let _ = slot.set(crate::shm::zone(&named, size).map_err(|m| format!("{m} in {at}"))?);
                        Ok(())
                    }));
                }
                continue
            }
            if st.args[0] == "cookie" {
                up.sticky_cookie = Some(crate::upstream::StickyCookie::parse(&self.names, &st.args[1..]).map_err(|e| format!("{e} in {}", st.at))?);
                continue
            }
            up.sticky_route = st.args[1..].iter().map(|a| Template::parse_in(&self.names, a).map_err(|e| format!("{e} in {}", st.at))).collect::<Result<_, _>>()?;
        }
        for (name, h, used) in hashes {
            let key = self.template(&h.args[0]).map_err(|e| format!("{e} in {}", h.at))?;
            if !used { continue }
            let up = self.upstreams.get_mut(&name).and_then(Arc::get_mut).ok_or("an upstream is shared before it is read")?;
            up.balance = match h.args.get(1) {
                Some(_) => Balance::Consistent(key, crate::stream_proxy::chash_points(up.peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, &*p.name, p.weight as u64)))),
                None => Balance::Hash(key),
            };
        }
        let min = 8 * self.host.page_size();
        let names = std::mem::take(&mut self.names);
        let req = crate::limit::declare(block, &names, min, &mut self.record_shm());
        let conn = if req.is_ok() { crate::limit::declare_conn(block, &names, min, &mut self.record_shm()) } else { Ok(Vec::new()) };
        self.names = names;
        (self.limit_zones, self.conn_zones) = (req?, conn?);
        self.level(block, HTTP, &mut level)?;
        let servers = block.iter().filter(|d| d.name == "server");
        let servers: Vec<Server> = servers.map(|d| self.server(d.block.as_deref().unwrap_or_default(), &level, &d.at).map(|s| Server { at: d.at.clone(), ..s })).collect::<Result<_, _>>()?;
        if servers.iter().any(|s| s.level.large_header_buffers.1 < s.level.connection_pool) { return Err("the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\"".into()) }
        certified(&servers, &block.iter().filter(|d| d.name == "server").map(|d| d.at.as_str()).collect::<Vec<_>>())?;
        let tls: Vec<SocketAddr> = servers.iter().flat_map(|s| s.ssl.iter().copied()).collect();
        servers.iter().filter(|s| s.listen.iter().any(|a| tls.contains(a))).try_for_each(|s| small_ssl_buffer(&s.level))?;
        let given = |block: &[Directive], name| block.iter().any(|d| d.name == name);
        let default = |name| !given(block, name) && block.iter().any(|d| d.name == "server" && !given(d.block.as_deref().unwrap_or_default(), name));
        if default("client_body_temp_path") { self.temp_path("client_body_temp", &[], None)?; }
        servers.iter().flat_map(|s| [&s.level].into_iter().chain(s.locations.iter().map(|l| &l.level))).try_for_each(|l| {
            check_buffers("proxy", (l.proxy_buffer_size, l.proxy_buffers), (l.proxy_busy_buffers_size, l.proxy_temp_file_write_size, l.proxy_max_temp_file_size))?;
            check_buffers("fastcgi", (l.fastcgi_buffer_size, l.fastcgi_buffers), (l.fastcgi_busy_buffers_size, l.fastcgi_temp_file_write_size, l.fastcgi_max_temp_file_size))?;
            check_buffers("scgi", (l.scgi_buffer_size, l.scgi_buffers), (l.scgi_busy_buffers_size, l.scgi_temp_file_write_size, l.scgi_max_temp_file_size))?;
            check_buffers("uwsgi", (l.uwsgi_buffer_size, l.uwsgi_buffers), (l.uwsgi_busy_buffers_size, l.uwsgi_temp_file_write_size, l.uwsgi_max_temp_file_size))
        })?;
        if default("proxy_temp_path") { self.temp_path("proxy_temp", &[1, 2], None)?; }
        if default("fastcgi_temp_path") { self.temp_path("fastcgi_temp", &[1, 2], None)?; }
        if default("uwsgi_temp_path") { self.temp_path("uwsgi_temp", &[1, 2], None)?; }
        if default("scgi_temp_path") { self.temp_path("scgi_temp", &[1, 2], None)?; }
        block.iter().filter(|d| d.name == "server").try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))?;
        Ok(servers)
    }
}
