use super::*;

#[derive(Debug, Clone)]
pub(super) struct MailServer {
    pub listen: Vec<SocketAddr>,
    pub sockets: Vec<(SocketAddr, Listening)>,
    pub binds: Vec<SocketAddr>,
    pub protocol: crate::mail::Protocol,
    pub name: String,
    pub capabilities: Vec<String>,
    pub auth: u8,
    pub starttls: crate::mail::Starttls,
    pub ssl: Vec<SocketAddr>,
    pub verify: u8,
    pub pass_client_cert: bool,
    pub max_errors: u32,
    pub timeout: Duration,
    pub proxy_timeout: Duration,
    pub auth_http: Option<crate::mail::AuthHttp>,
    pub pass_error_message: bool,
    pub proxy_protocol: Vec<SocketAddr>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub send_proxy_protocol: bool,
    pub smtp_auth: bool,
    pub xclient: bool,
    pub auth_http_headers: String,
    pub resolver: Option<(usize, Vec<String>)>,
    pub resolver_timeout: Duration,
    pub client_buffer: usize,
    pub imap_client_buffer: usize,
    pub proxy_buffer: usize,
    pub auth_http_timeout: Duration,
    pub greeting_delay: Duration,
}

pub(super) struct MailRead {
    pub server: MailServer,
    pub error_log: Vec<super::log::ErrorPlain>,
}

pub(super) fn build_servers(read: Vec<MailRead>, logs: &super::log::BuiltLogs, analyzing: bool) -> Vec<Arc<crate::mail::Server>> {
    let mut resolvers = HashMap::new();
    read.into_iter().map(|MailRead { server, error_log }| {
        let resolver = plain::built(&mut resolvers, &server.resolver, plain::resolver_for(analyzing));
        Arc::new(server.build(logs.errors(&error_log), resolver))
    }).collect()
}

impl MailServer {
    fn build(self, error_log: Vec<(Arc<crate::log::Log>, usize)>, resolver: Option<Arc<Resolver>>) -> crate::mail::Server {
        let mut server = crate::mail::Server::new(self.listen, self.protocol, self.name, &self.capabilities, self.auth);
        (server.sockets, server.binds) = (self.sockets, self.binds);
        server.timeout = self.timeout;
        server.proxy_timeout = self.proxy_timeout;
        server.pass_error_message = self.pass_error_message;
        server.max_errors = self.max_errors;
        (server.proxy_protocol, server.send_proxy_protocol, server.smtp_auth, server.xclient) = (self.proxy_protocol, self.send_proxy_protocol, self.smtp_auth, self.xclient);
        server.auth_http_headers = self.auth_http_headers;
        server.real_ip_from = self.real_ip_from;
        server.resolver = resolver.map(|r| (r, self.resolver_timeout));
        server.client_buffer = self.client_buffer;
        (server.imap_client_buffer, server.proxy_buffer, server.auth_http_timeout) = (self.imap_client_buffer, self.proxy_buffer, self.auth_http_timeout);
        server.greeting_delay = self.greeting_delay;
        server.auth_http = self.auth_http;
        server.error_log = error_log;
        server.starttls = self.starttls;
        (server.ssl, server.verify, server.pass_client_cert) = (self.ssl, self.verify, self.pass_client_cert);
        server
    }
}

pub(super) fn mail_server(host: &dyn Host, d: &Directive, l: &MailLevel, seen: &mut Vec<SocketAddr>, analysis: bool) -> Result<(MailServer, Option<String>), String> {
    use crate::mail::{Protocol, Starttls};
    let inner = d.block.as_deref().unwrap_or_default();
    let mut listen = Vec::new();
    let mut guessed = None;
    let (mut ssl, mut ssl_at, mut proxy_protocol) = (Vec::new(), None, Vec::new());
    let (mut sockets, mut binds) = (Vec::new(), Vec::new());
    for e in inner.iter().filter(|e| e.name == "listen") {
        let addr = listen_addr(host, &e.args[0], analysis).map_err(|m| format!("{m} in {}", e.at))?;
        let params = listening(&e.args[1..], &e.at, &["bind", "ssl", "proxy_protocol", "backlog=", "rcvbuf=", "sndbuf=", "ipv6only=", "multipath", "so_keepalive="])?;
        if seen.contains(&addr) { return Err(format!("duplicate \"{addr}\" address and port pair in {}", e.at)) }
        seen.push(addr);
        if params != Listening::default() { sockets.push((addr, params)) }
        if e.args[1..].iter().any(|p| p != "ssl" && p != "proxy_protocol") { binds.push(addr) }
        listen.push(addr);
        if e.args[1..].iter().any(|p| p == "ssl") { ssl.push(addr); ssl_at.get_or_insert_with(|| e.at.clone()); }
        if e.args[1..].iter().any(|p| p == "proxy_protocol") { proxy_protocol.push(addr) }
        if guessed.is_none() { guessed = Protocol::by_port(addr.port()) }
    }
    if listen.is_empty() { return Err(format!("no \"listen\" is defined for server in {}", d.at)) }
    let protocol = l.protocol.or(guessed).ok_or_else(|| format!("unknown mail protocol for server in {}", d.at))?;
    if l.auth_http.is_none() { return Err(format!("no \"auth_http\" is defined for server in {}", d.at)) }
    let i = protocol as usize;
    let capabilities = l.capabilities[i].clone().unwrap_or_else(|| protocol.default_capabilities());
    let name = l.server_name.clone().unwrap_or_else(|| crate::vars::hostname().to_lowercase());
    let auth = l.auth[i].unwrap_or_else(|| protocol.default_auth());
    let auth_http = l.auth_http.as_deref().and_then(crate::mail::AuthHttp::parse).filter(|_| !analysis)
        .and_then(|(host_name, uri)| self::listen(host, &host_name).ok().map(|addr| crate::mail::AuthHttp { addr, host: host_name, uri }));
    let server = MailServer {
        listen, sockets, binds, protocol, name, capabilities, auth,
        starttls: l.starttls.as_ref().map_or(Starttls::Off, |s| s.0),
        ssl, verify: l.verify, pass_client_cert: l.pass_client_cert, max_errors: l.max_errors,
        timeout: l.timeout, proxy_timeout: l.proxy_timeout, auth_http, pass_error_message: l.pass_error_message,
        proxy_protocol, real_ip_from: l.real_ip_from.clone().unwrap_or_default(),
        send_proxy_protocol: l.proxy_protocol, smtp_auth: l.smtp_auth, xclient: l.xclient,
        auth_http_headers: l.auth_http_headers.clone().unwrap_or_default(), resolver: l.resolver.clone(), resolver_timeout: l.resolver_timeout,
        client_buffer: l.client_buffer, imap_client_buffer: l.imap_client_buffer, proxy_buffer: l.proxy_buffer,
        auth_http_timeout: l.auth_http_timeout, greeting_delay: l.greeting_delay,
    };
    Ok((server, ssl_at))
}

impl Builder<'_> {
    pub(super) fn mail(&mut self, block: &[Directive]) -> Result<Vec<MailRead>, String> {
        use crate::mail::Starttls;
        let top = self.mail_level(block, MAIL, MailLevel::default())?;
        let mut servers = Vec::new();
        let mut seen: Vec<SocketAddr> = Vec::new();
        for d in block.iter().filter(|d| d.name == "server") {
            let inner = d.block.as_deref().unwrap_or_default();
            let l = self.mail_level(inner, MSRV, top.clone())?;
            let (server, ssl_at) = mail_server(self.host, d, &l, &mut seen, self.analysis)?;
            let protocol = server.protocol;
            let error_log = l.error_log.clone().unwrap_or_else(|| self.errors.clone());
            let starttls = l.starttls.as_ref().filter(|s| s.0 != Starttls::Off).map(|s| ("starttls", &s.1));
            if let Some((mode, at)) = ssl_at.as_ref().map(|at| ("listen ... ssl", at)).or(starttls) {
                if l.certificates.is_empty() { return Err(format!("no \"ssl_certificate\" is defined for the \"{mode}\" directive in {at}")) }
                if [1, 2].contains(&l.verify) && l.client_certificate.is_none() && l.trusted_certificate.is_none() { return Err("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client".into()) }
            }
            if !l.certificates.is_empty() && !self.analysis {
                let keys = &l.keys;
                if keys.len() < l.certificates.len() { return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\" in {}", l.certificates[keys.len()].0.display(), l.certificates[keys.len()].1)) }
                let files: Vec<(PathBuf, PathBuf)> = l.certificates.iter().zip(keys).map(|(c, k)| (c.0.clone(), k.clone())).collect();
                let client_ca = l.client_certificate.as_ref().filter(|_| l.verify > 0);
                let trust: Vec<PathBuf> = [l.trusted_certificate.as_ref(), client_ca].into_iter().flatten().cloned().collect();
                let options = crate::tls::Options { verify: l.verify > 0, sessions: l.sessions.clone(), compress: l.compress, ciphers: None, protocols: l.protocols, prefer: l.prefer, curves: l.curves.clone(), crl: l.crl.clone().filter(|_| l.verify > 0), depth: l.depth, ocsp: None, ticket_keys: l.ticket_keys.clone(), stapling: None, client_ca: l.client_certificate.clone(), tls13: None, ktls: false };
                let server = ssl::ServerLoad { files, passwords: l.password_file.clone(), named: None, trust, session_zone: l.session_zone.clone(), options };
                let load = ssl::MailLoad { index: servers.len(), ciphers: l.ciphers.clone(), commands: l.conf_commands.clone(), alpn: protocol.alpn(), server };
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::Tls(ssl::Load::Mail(Box::new(load)))));
            }
            if let Some(file) = l.dhparam.as_ref().filter(|_| ssl_at.is_some() || starttls.is_some()).filter(|_| !self.analysis) {
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::Tls(ssl::Load::Dhparam(file.clone()))));
            }
            servers.push(MailRead { server, error_log });
        }
        Ok(servers)
    }

    pub(super) fn mail_level(&mut self, block: &[Directive], ctx: u16, mut l: MailLevel) -> Result<MailLevel, String> {
        use crate::mail::{Protocol, Starttls};
        let (mut caps_set, mut certs_set, mut logs_set, mut headers_set, mut real_set, mut keys_set) = ([false; 3], [false; 2], false, false, false, false);
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            let at = |m: String| format!("{m} in {}", d.at);
            let protocol = |n: &str| Protocol::named(n.split('_').next().unwrap_or_default());
            match d.name.as_str() {
                "server_name" => l.server_name = Some(d.args[0].clone()),
                "timeout" => l.timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_timeout" => l.proxy_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_pass_error_message" => l.pass_error_message = flag(d).map_err(at)?,
                "error_log" => {
                    let log = self.error_log(&d.args, &d.at)?;
                    if !logs_set { l.error_log = Some(Vec::new()); logs_set = true; }
                    l.error_log.get_or_insert_default().push(log);
                }
                "auth_http" => {
                    let url = d.args[0].strip_prefix("http://").unwrap_or(&d.args[0]);
                    let host = url.split('/').next().unwrap_or_default();
                    if !self.analysis && listen(self.host, host).is_err() {
                        return Err(at(format!("host not found in auth_http \"{}\"", d.args[0])));
                    }
                    l.auth_http = Some(d.args[0].clone());
                }
                "protocol" => l.protocol = Some(Protocol::named(&d.args[0]).ok_or_else(|| at(format!("unknown protocol \"{}\"", d.args[0])))?),
                "imap_capabilities" | "pop3_capabilities" | "smtp_capabilities" => {
                    let i = protocol(&d.name).map_or(0, |p| p as usize);
                    if !caps_set[i] { l.capabilities[i] = Some(Vec::new()); caps_set[i] = true; }
                    l.capabilities[i].get_or_insert_default().extend(d.args.iter().cloned());
                }
                "imap_auth" | "pop3_auth" | "smtp_auth" => {
                    let p = protocol(&d.name).unwrap_or(Protocol::Imap);
                    let bits = crate::mail::auth_methods(p, &d.args).map_err(at)?;
                    l.auth[p as usize] = Some(l.auth[p as usize].filter(|_| block[..i].iter().any(|b| b.name == d.name)).unwrap_or(0) | bits);
                }
                "starttls" => l.starttls = Some((match d.args[0].as_str() { "on" => Starttls::On, "off" => Starttls::Off, "only" => Starttls::Only, v => return Err(at(format!("invalid value \"{v}\""))) }, d.at.clone())),
                "ssl_certificate" => {
                    if !certs_set[0] { l.certificates.clear(); certs_set[0] = true; }
                    l.certificates.push((self.path(&d.args[0]), d.at.clone()));
                }
                "ssl_certificate_key" => {
                    if !certs_set[1] { l.keys.clear(); certs_set[1] = true; }
                    l.keys.push(crate::tls::key_path(self.prefix, &d.args[0]));
                }
                "ssl_verify_client" => l.verify = verify_client(&d.args[0]).map_err(at)?,
                "ssl_client_certificate" => l.client_certificate = Some(self.path(&d.args[0])),
                "ssl_password_file" => l.password_file = Some(self.path(&d.args[0])),
                "ssl_protocols" => l.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ciphers" => l.ciphers = Some((d.args[0].clone(), d.at.clone())),
                "ssl_prefer_server_ciphers" => l.prefer = flag(d).map_err(at)?,
                "ssl_session_tickets" => l.sessions.tickets = flag(d).map_err(at)?,
                "ssl_session_cache" => (l.sessions.cache, l.sessions.builtin, l.session_zone) = self.session_cache(d)?,
                "ssl_session_timeout" => l.sessions.timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_conf_command" => {
                    if !block[..i].iter().any(|b| b.name == d.name) { l.conf_commands.clear() }
                    let value = if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    l.conf_commands.push((d.args[0].clone(), value));
                }
                "ssl_trusted_certificate" => l.trusted_certificate = Some(self.path(&d.args[0])),
                "ssl_certificate_compression" => l.compress = flag(d).map_err(at)?,
                "ssl_crl" => l.crl = Some(self.path(&d.args[0])),
                "ssl_dhparam" => l.dhparam = Some(self.path(&d.args[0])),
                "ssl_ecdh_curve" => l.curves = Some(d.args[0].clone()),
                "ssl_session_ticket_key" => {
                    if !keys_set { l.ticket_keys.clear(); keys_set = true; }
                    l.ticket_keys.push(self.path(&d.args[0]));
                }
                "ssl_verify_depth" => l.depth = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse::<i64>().ok()).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?,
                "proxy" => { flag(d).map_err(at)?; }
                "auth_http_pass_client_cert" => l.pass_client_cert = flag(d).map_err(at)?,
                "max_errors" => l.max_errors = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_protocol" => l.proxy_protocol = flag(d).map_err(at)?,
                "proxy_smtp_auth" => l.smtp_auth = flag(d).map_err(at)?,
                "resolver" if d.args == ["off"] => l.resolver = None,
                "resolver" => {
                    self.resolver_noting(&d.args, &d.at).map_err(at)?;
                    l.resolver = Some((std::ptr::from_ref(d) as usize, d.args.clone()));
                }
                "resolver_timeout" => l.resolver_timeout = millis(&d.args[0]).map_err(at)?,
                "smtp_client_buffer" => l.client_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "imap_client_buffer" => l.imap_client_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "proxy_buffer" => l.proxy_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "auth_http_timeout" => l.auth_http_timeout = millis(&d.args[0]).map_err(at)?,
                "smtp_greeting_delay" => l.greeting_delay = millis(&d.args[0]).map_err(at)?,
                "xclient" => l.xclient = flag(d).map_err(at)?,
                "auth_http_header" => {
                    if !headers_set { l.auth_http_headers = Some(String::new()); headers_set = true; }
                    l.auth_http_headers.get_or_insert_default().push_str(&format!("{}: {}\r\n", d.args[0], d.args[1]));
                }
                "set_real_ip_from" => {
                    if !real_set { l.real_ip_from = Some(Vec::new()); real_set = true; }
                    l.real_ip_from.get_or_insert_default().extend(real_ip_from(self.host, &d.args[0]).map_err(at)?);
                }
                _ => {}
            }
        }
        Ok(l)
    }
}
