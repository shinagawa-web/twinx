use super::*;

#[derive(Debug, Clone)]
pub struct MailServer {
    pub listen: Vec<Socket>,
    pub sockets: Vec<(Socket, Listening)>,
    pub binds: Vec<Socket>,
    pub protocol: crate::mail::Protocol,
    pub name: String,
    pub capabilities: Vec<String>,
    pub auth: u8,
    pub starttls: crate::mail::Starttls,
    pub ssl: Vec<Socket>,
    pub verify: u8,
    pub pass_client_cert: bool,
    pub max_errors: u64,
    pub timeout: Duration,
    pub proxy_timeout: Duration,
    pub auth_http: Option<crate::mail::AuthHttp>,
    pub pass_error_message: bool,
    pub proxy_protocol: Vec<Socket>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub send_proxy_protocol: bool,
    pub smtp_auth: bool,
    pub xclient: bool,
    pub auth_http_headers: String,
    pub resolver: Option<usize>,
    pub resolver_timeout: Duration,
    pub client_buffer: u64,
    pub imap_client_buffer: u64,
    pub proxy_buffer: u64,
    pub auth_http_timeout: Duration,
    pub greeting_delay: Duration,
}

#[derive(Debug)]
pub struct MailRead {
    pub server: MailServer,
    pub error_log: Vec<super::log::ErrorPlain>,
    pub at: String,
    pub written: Vec<(&'static str, Written)>,
}

pub fn mail_server(host: &dyn Host, d: &Directive, l: &MailLevel, seen: &mut Vec<Socket>, analysis: bool) -> Result<(MailServer, Option<String>), String> {
    use crate::mail::{Protocol, Starttls};
    let inner = d.block.as_deref().unwrap_or_default();
    let mut listen = Vec::new();
    let mut guessed = None;
    let (mut ssl, mut ssl_at, mut proxy_protocol) = (Vec::new(), None, Vec::new());
    let (mut sockets, mut binds) = (Vec::new(), Vec::new());
    for e in inner.iter().filter(|e| e.name == "listen") {
        let addrs = listen_ports(host, &e.args[0], analysis, 0).map_err(|m| crate::units::at(e, m))?;
        let params = mail_listening(&e.args[1..], &e.at)?;
        if guessed.is_none() { guessed = addrs.first().and_then(|a| match a { Socket::Inet(a) => Protocol::by_port(a.port()), Socket::Unix(_) => None }) }
        for addr in addrs {
            if seen.contains(&addr) { return Err(format!("duplicate \"{}\" address and port pair in {}", shown(host, &e.args[0], &addr), e.at)) }
            seen.push(addr.clone());
            if params != Listening::default() { sockets.push((addr.clone(), params)) }
            if e.args[1..].iter().any(|p| p != "ssl" && p != "proxy_protocol") { binds.push(addr.clone()) }
            if e.args[1..].iter().any(|p| p == "ssl") { ssl.push(addr.clone()); ssl_at = Some(e.at.clone()); }
            if e.args[1..].iter().any(|p| p == "proxy_protocol") { proxy_protocol.push(addr.clone()) }
            listen.push(addr);
        }
    }
    if listen.is_empty() { return Err(format!("no \"listen\" is defined for server in {}", d.at)) }
    let protocol = l.protocol.or(guessed).ok_or_else(|| format!("unknown mail protocol for server in {}", d.at))?;
    if l.auth_http.is_none() { return Err(format!("no \"auth_http\" is defined for server in {}", d.at)) }
    let i = protocol as usize;
    let capabilities = l.capabilities[i].clone().unwrap_or_else(|| protocol.default_capabilities());
    let name = l.server_name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| host.hostname().unwrap_or_default().to_lowercase());
    let auth = l.auth[i].unwrap_or_else(|| protocol.default_auth());
    let auth_http = l.auth_http.as_deref().and_then(crate::mail::AuthHttp::parse).filter(|_| !analysis).and_then(|(host_name, uri)| match crate::addr::Socket::unix(&host_name) {
        Some(addr) => Some(crate::mail::AuthHttp { addr, host: "localhost".into(), uri }),
        None => self::listen(host, &host_name).ok().map(|addr| {
            let name = if crate::addr::has_port(&host_name) { host_name.rsplit_once(':').map_or("", |(name, _)| name) } else { &host_name };
            crate::mail::AuthHttp { addr: addr.into(), host: name.into(), uri }
        }),
    });
    let server = MailServer {
        listen, sockets, binds, protocol, name, capabilities, auth,
        starttls: l.starttls.as_ref().map_or(Starttls::Off, |s| s.0),
        ssl, verify: l.verify, pass_client_cert: l.pass_client_cert, max_errors: l.max_errors,
        timeout: l.timeout, proxy_timeout: l.proxy_timeout, auth_http, pass_error_message: l.pass_error_message,
        proxy_protocol, real_ip_from: l.real_ip_from.clone().unwrap_or_default(),
        send_proxy_protocol: l.proxy_protocol, smtp_auth: l.smtp_auth, xclient: l.xclient,
        auth_http_headers: l.auth_http_headers.clone().unwrap_or_default(), resolver: l.resolver, resolver_timeout: l.resolver_timeout,
        client_buffer: l.client_buffer, imap_client_buffer: l.imap_client_buffer, proxy_buffer: l.proxy_buffer,
        auth_http_timeout: l.auth_http_timeout, greeting_delay: l.greeting_delay,
    };
    Ok((server, ssl_at))
}

impl Builder<'_> {
    pub fn mail(&mut self, block: &[Directive]) -> Result<Vec<MailRead>, String> {
        use crate::mail::Starttls;
        self.zone_clash = crate::limit::zone_clash(block, None, 8 * self.host.page_size(), &mut self.declared_zones)?;
        let top = self.mail_level(block, MAIL, MailLevel::default())?;
        let mut servers = Vec::new();
        let mut seen: Vec<Socket> = Vec::new();
        for (nth, d) in block.iter().filter(|d| d.name == "server").enumerate() {
            let all_read = self.block_read(&[Context::Mail], Context::MailServer, nth);
            let inner = d.block.as_deref().unwrap_or_default();
            let l = self.mail_level(inner, MSRV, top.clone())?;
            inner.iter().filter(|e| e.name == "listen").for_each(|e| self.note_host(e, &e.args[0]));
            let (server, ssl_at) = mail_server(self.host, d, &l, &mut seen, self.names_noted())?;
            let protocol = server.protocol;
            let error_log = l.error_log.clone().unwrap_or_else(|| self.errors.clone());
            let starttls = l.starttls.as_ref().filter(|s| s.0 != Starttls::Off).map(|s| ("starttls", &s.1));
            let ssl_on = l.ssl_on.as_ref().filter(|s| s.0).map(|s| ("ssl", &s.1));
            let mut written = all_written(inner, "listen");
            written.extend(["protocol", "starttls"].into_iter().filter_map(|name| last_written([block, inner], name)));
            written.extend(ssl_on.and_then(|_| last_written([block, inner], "ssl")));
            written.extend(last_written([block, inner], "auth_http"));
            let mut missing_ca = None;
            let keyless = l.certificates.last().filter(|_| l.keys.len() < l.certificates.len()).map(|c| crate::tls::shown_in(self.conf_prefix(), c));
            let missing_key = |mode: &str| keyless.as_ref().map(|cert| match l.keys.is_empty() {
                true => format!("no \"ssl_certificate_key\" is defined for the \"{mode}\" directive"),
                false => format!("no \"ssl_certificate_key\" is defined for certificate \"{cert}\" and the \"{mode}\" directive"),
            });
            if let Some(at) = ssl_on.filter(|_| ssl_at.is_none()).map(|s| s.1) {
                let what = if l.certificates.is_empty() { Some("no \"ssl_certificate\" is defined for the \"ssl\" directive".to_string()) } else { missing_key("ssl") };
                if let Some(what) = what {
                    if all_read { return Err(format!("{what} in {at}")) }
                    self.note(at, what);
                }
            } else if let Some((mode, at)) = ssl_at.as_ref().map(|at| ("listen ... ssl", at)).or(starttls) {
                if l.certificates.is_empty() {
                    let what = format!("no \"ssl_certificate\" is defined for the \"{mode}\" directive");
                    if !self.analysis || all_read { return Err(format!("{what} in {at}")) }
                    self.note(at, what);
                }
                if let Some(what) = missing_key(mode) {
                    if !self.analysis { return Err(format!("{what} in {at}")) }
                    self.note_refusal(at, what.clone(), what, all_read)
                }
                missing_ca = keyless.is_none().then(|| super::ssl::verify_client_missing_ca(l.verify, l.client_certificate.is_some(), l.trusted_certificate.is_some())).flatten();
            }
            let triggered = ssl_at.is_some() || starttls.is_some() || ssl_on.is_some();
            let read = triggered && self.analysis && !self.loading && !self.host.files().complete() && !l.certificates.is_empty() && l.keys.len() >= l.certificates.len();
            if let Some(e) = missing_ca.filter(|_| !read) { return Err(e.into()) }
            if read {
                use crate::tls_files::Kind;
                let given = |name: &str| inner.iter().rfind(|e| e.name == name).or_else(|| block.iter().rfind(|e| e.name == name)).map_or(d.at.as_str(), |e| e.at.as_str()).to_string();
                let mut files = Vec::new();
                for (cert, key) in l.certificates.iter().zip(&l.keys) {
                    files.extend([(Kind::Certificate, cert.clone(), given("ssl_certificate")), (Kind::Key, key.clone(), given("ssl_certificate_key"))]);
                }
                if let Some(e) = missing_ca {
                    let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files, passwords: l.password_file.clone(), stapling: None };
                    self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::TlsFiles(load)));
                    self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::Tls(ssl::Load::Refused { error: e.into() })));
                    servers.push(MailRead { server, error_log, at: d.at.clone(), written });
                    continue;
                }
                let cas = [(Kind::Client, l.client_certificate.as_ref()), (Kind::Trusted, l.trusted_certificate.as_ref()), (Kind::Crl, l.crl.as_ref())];
                files.extend(cas.into_iter().filter(|_| l.verify > 0).filter_map(|(kind, path)| path.map(|p| (kind, p.clone(), given(kind.directive())))));
                files.extend(l.dhparam.iter().map(|f| (Kind::Dhparam, f.clone(), given("ssl_dhparam"))));
                files.extend(crate::tls_files::conf_ca_files(&l.conf_commands, &given("ssl_conf_command")));
                files.extend(l.ticket_keys.iter().map(|f| (Kind::TicketKey, f.clone(), self.block_end.clone())));
                let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files, passwords: l.password_file.clone(), stapling: None };
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::TlsFiles(load)));
            }
            if !l.certificates.is_empty() && (ssl_at.is_some() || starttls.is_some() || ssl_on.is_some()) && self.analysis && !self.loading {
                let ciphers = l.ciphers.as_ref().map(|c| crate::tls_names::server_ciphers(&c.0, l.protocols).map(drop)).filter(|r| r.as_ref().is_err_and(|e| !e.ends_with("is not implemented by twinx")));
                let curves = l.curves.as_deref().map(crate::tls_names::server_curves);
                let commands = l.conf_commands.iter().filter(|_| keyless.is_none()).map(|c| conf_commands("ssl_conf_command", std::slice::from_ref(c), &mut { l.protocols }).map(drop)).filter(|r| r.as_ref().is_err_and(|e| !e.ends_with("is not implemented by twinx")));
                if let Some(Err(error)) = ciphers.into_iter().chain(curves).chain(commands).find(Result::is_err) {
                    self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::Tls(ssl::Load::Refused { error })));
                }
            }
            if !l.certificates.is_empty() && (ssl_at.is_some() || starttls.is_some() || ssl_on.is_some()) && (!self.analysis || self.loading) {
                let keys = &l.keys;
                let files: Vec<(PathBuf, PathBuf)> = l.certificates.iter().zip(keys).map(|(c, k)| (c.clone(), k.clone())).collect();
                let client_ca = l.client_certificate.as_ref().filter(|_| l.verify > 0);
                let trust: Vec<PathBuf> = [l.trusted_certificate.as_ref(), client_ca].into_iter().flatten().cloned().collect();
                let options = ssl::ServerOptions { verify: l.verify > 0, sessions: ssl::SessionOptions { zone: l.session_zone.clone(), ..l.sessions.clone() }, compress: l.compress, ciphers: None, protocols: l.protocols, prefer: l.prefer, curves: l.curves.clone(), crl: l.crl.clone().filter(|_| l.verify > 0), depth: l.depth, ocsp: None, ticket_keys: l.ticket_keys.clone(), stapling: None, client_ca: l.client_certificate.clone() };
                let server = ssl::ServerLoad { files, passwords: l.password_file.clone(), named: None, trust, options };
                let load = ssl::MailLoad { index: servers.len(), ciphers: l.ciphers.clone(), commands: l.conf_commands.clone(), dhparam: l.dhparam.clone(), alpn: protocol.alpn(), server };
                self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Mail), journal::Load::Tls(ssl::Load::Mail(Box::new(load)))));
            }
            servers.push(MailRead { server, error_log, at: d.at.clone(), written });
        }
        Ok(servers)
    }

    pub fn mail_level(&mut self, block: &[Directive], ctx: u16, mut l: MailLevel) -> Result<MailLevel, String> {
        use crate::mail::{Protocol, Starttls};
        let (mut caps_set, mut certs_set, mut logs_set, mut headers_set, mut real_set, mut keys_set) = ([false; 3], [false; 2], false, false, false, false);
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            if let Some((_, e)) = self.zone_clash.as_ref().filter(|c| c.0 == std::ptr::from_ref(d) as usize) { return Err(e.clone()) }
            once_in(&block[..i], d, &["server_name"])?;
            duplicate_values(&block[..i], d, &mut self.obsolete);
            let at = |m: String| crate::units::at(d, m);
            let protocol = |n: &str| Protocol::named(n.split('_').next().unwrap_or_default());
            match d.name.as_str() {
                "server_name" => l.server_name = Some(d.args[0].clone()),
                "listen" if ctx == MSRV => { listen_ports(self.host, &d.args[0], self.names_noted(), 0).map_err(at)?; }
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
                    if let Some(e) = url_error(url, true, false).or_else(|| crate::addr::unix_error(url, true)) { return Err(at(format!("{e} in auth_http \"{url}\""))) }
                    let host = url.split('/').next().unwrap_or_default();
                    let unix = unix_url(url).is_some();
                    let noted = self.names_noted() && !listen_name(host).is_some_and(|name| crate::addr::not_found(self.host, name));
                    if !noted && !unix && listen(self.host, host).is_err() {
                        return Err(at(format!("host not found in auth_http \"{url}\"")));
                    }
                    self.note_host(d, host);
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
                "ssl" => {
                    let on = self.deprecated_ssl(d)?;
                    if on && block[..i].iter().rfind(|b| b.name == "starttls").is_some_and(|b| !b.args[0].eq_ignore_ascii_case("off")) { return Err(at("\"starttls\" directive conflicts with \"ssl on\"".into())) }
                    l.ssl_on = Some((on, d.at.clone()));
                }
                "starttls" => {
                    let mode = crate::units::word(&d.args[0], &[("off", Starttls::Off), ("on", Starttls::On), ("only", Starttls::Only)]).map_err(at)?;
                    if mode != Starttls::Off && block[..i].iter().rfind(|b| b.name == "ssl").is_some_and(|b| b.args[0].eq_ignore_ascii_case("on")) { return Err(at("\"ssl\" directive conflicts with \"starttls\"".into())) }
                    l.starttls = Some((mode, d.at.clone()));
                }
                "ssl_certificate" => {
                    if !certs_set[0] { l.certificates.clear(); certs_set[0] = true; }
                    l.certificates.push(crate::tls::certificate_path(self.conf_prefix(), &d.args[0]));
                }
                "ssl_certificate_key" => {
                    if !certs_set[1] { l.keys.clear(); certs_set[1] = true; }
                    l.keys.push(crate::tls::key_path(self.conf_prefix(), &d.args[0]));
                }
                "ssl_verify_client" => l.verify = verify_client(&d.args[0]).map_err(at)?,
                "ssl_client_certificate" => l.client_certificate = self.optional_path(&d.args[0]),
                "ssl_password_file" => {
                    l.password_file = Some(self.conf_path(&d.args[0]));
                    let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files: vec![(crate::tls_files::Kind::Password, self.conf_path(&d.args[0]), d.at.clone())], passwords: None, stapling: None };
                    self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::TlsFiles(load)));
                }
                "ssl_protocols" => l.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ciphers" => l.ciphers = Some((d.args[0].clone(), d.at.clone())),
                "ssl_prefer_server_ciphers" => l.prefer = flag(d).map_err(at)?,
                "ssl_session_tickets" => l.sessions.tickets = flag(d).map_err(at)?,
                "ssl_session_cache" => (l.sessions.cache, l.sessions.builtin, l.session_zone) = self.session_cache(d)?,
                "ssl_session_timeout" => l.sessions.timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_conf_command" => {
                    if !block[..i].iter().any(|b| b.name == d.name) { l.conf_commands.clear() }
                    let value = if conf_command_file(&d.args[0]) { self.conf_path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    self.note_option(d);
                    l.conf_commands.push((d.args[0].clone(), value));
                }
                "ssl_trusted_certificate" => l.trusted_certificate = self.optional_path(&d.args[0]),
                "ssl_certificate_compression" => l.compress = flag(d).map_err(at)?,
                "ssl_crl" => l.crl = self.optional_path(&d.args[0]),
                "ssl_dhparam" => l.dhparam = self.optional_path(&d.args[0]),
                "ssl_ecdh_curve" => { self.note_curves(d); l.curves = Some(d.args[0].clone()) }
                "ssl_session_ticket_key" => {
                    if !keys_set { l.ticket_keys.clear(); keys_set = true; }
                    l.ticket_keys.push(self.conf_path(&d.args[0]));
                }
                "ssl_verify_depth" => l.depth = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse::<i64>().ok()).and_then(|n| u64::try_from(n).ok()).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?,
                "proxy" => { flag(d).map_err(at)?; }
                "auth_http_pass_client_cert" => l.pass_client_cert = flag(d).map_err(at)?,
                "max_errors" => l.max_errors = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
                "proxy_protocol" => l.proxy_protocol = crate::units::proxy_protocol(d).map_err(at)?,
                "proxy_smtp_auth" => l.smtp_auth = flag(d).map_err(at)?,
                "resolver" if d.args == ["off"] => l.resolver = None,
                "resolver" => l.resolver = Some(self.resolver(d).map_err(at)?),
                "resolver_timeout" => l.resolver_timeout = millis(&d.args[0]).map_err(at)?,
                "smtp_client_buffer" => l.client_buffer = size(&d.args[0]).map_err(|_| at("invalid value".into()))?,
                "imap_client_buffer" => l.imap_client_buffer = size(&d.args[0]).map_err(|_| at("invalid value".into()))?,
                "proxy_buffer" => l.proxy_buffer = size(&d.args[0]).map_err(|_| at("invalid value".into()))?,
                "auth_http_timeout" => l.auth_http_timeout = millis(&d.args[0]).map_err(at)?,
                "smtp_greeting_delay" => l.greeting_delay = millis(&d.args[0]).map_err(at)?,
                "xclient" => l.xclient = flag(d).map_err(at)?,
                "auth_http_header" => {
                    if !headers_set { l.auth_http_headers = Some(String::new()); headers_set = true; }
                    l.auth_http_headers.get_or_insert_default().push_str(&format!("{}: {}\r\n", d.args[0], d.args[1]));
                }
                "set_real_ip_from" => {
                    if !real_set { l.real_ip_from = Some(Vec::new()); real_set = true; }
                    l.real_ip_from.get_or_insert_default().extend(self.real_ip_from(d)?);
                }
                _ => {}
            }
        }
        Ok(l)
    }
}

#[cfg(test)]
mod tests {
    use crate::nginx_version::VERSIONS;

    fn refused(minor: &str, outer: &str, inner: &str) -> Option<String> {
        let text = format!("events {{ }}\nmail {{\nauth_http 127.0.0.1:1; {outer}\nserver {{\nprotocol imap; {inner}\n}}\n}}\n");
        crate::report::tests::checked_at(minor, &text).error.map(|e| e.to_string())
    }

    fn failed(minor: &str, name: &str, value: &str) -> String {
        let old = minor.trim_start_matches("1.").parse::<u8>().unwrap() < 25;
        let (reason, code) = if name == "Nope" { ("unknown cmd name:cmd=Nope".to_string(), "182") } else { (format!("bad value:cmd={name}, value={value}"), "180") };
        let queue = if old { format!("error:1414E{code}:SSL routines:SSL_CONF_cmd:{reason}") } else { format!("error:0A000{code}:SSL routines::{reason}") };
        format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed (SSL: {queue})")
    }

    const TLS: &str = "listen 1993 ssl; ssl_certificate a.crt; ssl_certificate_key a.key;";

    #[test]
    fn a_bad_ssl_conf_command_is_refused_in_a_server_with_tls() {
        for minor in VERSIONS.iter().map(|v| v.minor).filter(|m| *m != "1.18") {
            for (name, value) in [("Nope", "on"), ("Options", "Nope")] {
                let command = format!("ssl_conf_command {name} {value};");
                let error = Some(failed(minor, name, value));
                assert_eq!(refused(minor, "", &format!("{TLS} {command}")), error, "{minor}");
                assert_eq!(refused(minor, &command, TLS), error, "{minor}");
                assert_eq!(refused(minor, "", &format!("{} starttls on; {command}", TLS.replace(" ssl;", ";"))), error, "{minor}");
                assert_eq!(refused(minor, &command, &format!("{TLS} ssl_conf_command MinProtocol TLSv1.2;")), None, "{minor}");
                assert_eq!(refused(minor, &command, "listen 1143;"), None, "{minor}");
            }
        }
    }

    #[test]
    fn a_bad_ssl_conf_command_comes_after_the_other_tls_errors_of_its_server() {
        for minor in ["1.19", "1.31"] {
            let command = "ssl_conf_command Nope on;";
            for (other, error) in [
                ("ssl_ciphers ECCdraft;", "SSL_CTX_set_cipher_list(\"ECCdraft\") failed"),
                ("ssl_ecdh_curve nope;", "SSL_CTX_set1_curves_list(\"nope\") failed"),
                ("ssl_verify_client on;", "no ssl_client_certificate"),
            ] {
                let got = refused(minor, "", &format!("{TLS} {command} {other}")).unwrap();
                assert!(got.starts_with(error), "{minor}: {got}");
            }
            let got = refused(minor, "", &format!("listen 1993 ssl; ssl_certificate a.crt; {command}")).unwrap();
            assert!(got.starts_with("no \"ssl_certificate_key\" is defined"), "{minor}: {got}");
        }
    }

    #[test]
    fn an_ssl_conf_command_twinx_does_not_implement_hides_no_bad_one() {
        let unimplemented = format!("{TLS} ssl_conf_command Options PrioritizeChaCha;");
        assert_eq!(refused("1.31", "", &unimplemented), None);
        assert_eq!(refused("1.31", "", &format!("{unimplemented} ssl_conf_command Nope on;")), Some(failed("1.31", "Nope", "on")));
    }
}
