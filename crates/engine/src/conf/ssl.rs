use super::*;
use crate::nginx_version::since;
pub use super::tls_load::*;

pub const SSL_DIRECTIVES: &[Spec] = &[
    ("ssl_session_cache", SSM, 1, 2, false),
    ("ssl_reject_handshake", SSM, 1, 1, false),
    ("ssl_stapling", SSM, 1, 1, false),
    ("ssl_stapling_file", SSM, 1, 1, false),
    ("ssl_stapling_responder", SSM, 1, 1, false),
    ("ssl_stapling_verify", SSM, 1, 1, false),
    ("ssl_certificate", SSM, 1, 1, false),
    ("ssl_certificate_key", SSM, 1, 1, false),
    ("ssl_password_file", SSM, 1, 1, false),
    ("ssl_certificate_cache", SSM, 1, 3, false),
    ("ssl_protocols", SSM, 1, usize::MAX, false),
    ("ssl_ciphers", SSM, 1, 1, false),
    ("ssl_prefer_server_ciphers", SSM, 1, 1, false),
    ("ssl_conf_command", SSM, 2, 2, false),
    ("ssl_verify_client", SSM, 1, 1, false),
    ("ssl_verify_depth", SSM, 1, 1, false),
    ("ssl_client_certificate", SSM, 1, 1, false),
    ("ssl_trusted_certificate", SSM, 1, 1, false),
    ("ssl_crl", SSM, 1, 1, false),
    ("ssl_ocsp", SSM, 1, 1, false),
    ("ssl_ocsp_responder", SSM, 1, 1, false),
    ("ssl_ocsp_cache", SSM, 1, 1, false),
    ("ssl_session_tickets", SSM, 1, 1, false),
    ("ssl_certificate_compression", SSM, 1, 1, false),
    ("ssl_dhparam", SSM, 1, 1, false),
    ("ssl_ech_file", SSM, 1, 1, false),
    ("ssl_ecdh_curve", SSM, 1, 1, false),
    ("ssl_session_ticket_key", SSM, 1, 1, false),
    ("ssl_session_timeout", SSM, 1, 1, false),
    ("ssl_certificate", MSM, 1, 1, false),
    ("ssl_certificate_key", MSM, 1, 1, false),
    ("ssl_verify_client", MSM, 1, 1, false),
    ("ssl_client_certificate", MSM, 1, 1, false),
    ("ssl_trusted_certificate", MSM, 1, 1, false),
    ("ssl_password_file", MSM, 1, 1, false),
    ("ssl_protocols", MSM, 1, usize::MAX, false),
    ("ssl_ciphers", MSM, 1, 1, false),
    ("ssl_prefer_server_ciphers", MSM, 1, 1, false),
    ("ssl_session_tickets", MSM, 1, 1, false),
    ("ssl_session_cache", MSM, 1, 2, false),
    ("ssl_session_timeout", MSM, 1, 1, false),
    ("ssl_conf_command", MSM, 2, 2, false),
    ("ssl_certificate_compression", MSM, 1, 1, false),
    ("ssl_crl", MSM, 1, 1, false),
    ("ssl_dhparam", MSM, 1, 1, false),
    ("ssl_ecdh_curve", MSM, 1, 1, false),
    ("ssl_session_ticket_key", MSM, 1, 1, false),
    ("ssl_verify_depth", MSM, 1, 1, false),
    ("ssl_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_key", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_compression", HTTP | SRV, 1, 1, false),
    ("ssl_ciphers", HTTP | SRV, 1, 1, false),
    ("ssl_protocols", HTTP | SRV, 1, usize::MAX, false),
    ("ssl_ecdh_curve", HTTP | SRV, 1, 1, false),
    ("ssl_prefer_server_ciphers", HTTP | SRV, 1, 1, false),
    ("ssl_reject_handshake", HTTP | SRV, 1, 1, false),
    ("ssl_conf_command", HTTP | SRV, 2, 2, false),
    ("ssl_session_cache", HTTP | SRV, 1, 2, false),
    ("ssl_session_tickets", HTTP | SRV, 1, 1, false),
    ("ssl_session_ticket_key", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_cache", HTTP | SRV, 1, 3, false),
    ("ssl_session_timeout", HTTP | SRV, 1, 1, false),
    ("ssl_password_file", HTTP | SRV, 1, 1, false),
    ("ssl_verify_client", HTTP | SRV, 1, 1, false),
    ("ssl_trusted_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_buffer_size", HTTP | SRV, 1, 1, false),
    ("ssl_dhparam", HTTP | SRV, 1, 1, false),
    ("ssl_ech_file", HTTP | SRV, 1, 1, false),
    ("ssl_early_data", HTTP | SRV, 1, 1, false),
    ("ssl_client_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_crl", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp", HTTP | SRV, 1, 1, false),
    ("ssl_stapling", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_file", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_responder", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_verify", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp_responder", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp_cache", HTTP | SRV, 1, 1, false),
    ("ssl_verify_depth", HTTP | SRV, 1, 1, false),
];

#[allow(dead_code)]
pub const SSL_NOTES: &[(&str, &str, &str)] = &[
    (
        "differs",
        "ssl_protocols SSLv2` / `SSLv3` / `TLSv1` / `TLSv1.1",
        "twinx has only TLS 1.2 and TLS 1.3. Both accept these values; nginx's OpenSSL has no SSLv2 or SSLv3 and keeps TLS 1.0 and 1.1 off at its default security level, so a TLS 1.0 or 1.1 client gets a handshake failure from either. nginx serves such a client when `ssl_ciphers` or `ssl_conf_command CipherString` lowers the level with `@SECLEVEL=0`; twinx refuses that list as not implemented (`harness/nginx-tests/extra/twinx_ssl_protocols_legacy.t`).",
    ),
    (
        "validated",
        "ssl_dhparam",
        "in http, stream and mail, nginx uses the DH parameters only for DHE suites, which rustls has not; with ECDHE the answers are the same. In a server that does TLS, twinx refuses what nginx refuses, with nginx's errors: a missing or unreadable file, a file of no DH parameters, and, from nginx 1.20, parameters below the 2048 bits OpenSSL's default security level asks for (before 1.20 nginx ignored that failure). A server whose `ssl_ciphers` allows only DHE suites with TLS 1.3 off would be left with none, so twinx refuses it as not implemented; with TLS 1.3 on it offers the TLS 1.3 suites alone (`harness/nginx-tests/extra/twinx_ssl_dhparam.t`).",
    ),
    (
        "differs",
        "ssl_ciphers",
        "in http, stream and mail, rustls offers for TLS 1.2 only ECDHE suites with AES-GCM or ChaCha20-Poly1305, over the X25519, P-256 and P-384 groups; RSA key exchange, CBC, CCM, ARIA, CAMELLIA and DHE suites and the X448 and P-521 groups are not available, so twinx offers only the suites of the list it has. A TLS 1.2 client that offers only the others, such as IE 11 on Windows 7 or 8.1 with an RSA certificate or Safari 6 to 8, connects to nginx but not to twinx (`harness/nginx-tests/extra/twinx_ssl_legacy_clients.t`). A list left with none of the suites rustls has gives the TLS 1.3 suites alone with TLS 1.3 on, and is refused as not implemented with TLS 1.3 off.",
    ),
];

pub const ECH_IGNORED: &str = "\"ssl_ech_file\" is not supported on this platform, ignored";

pub fn verify_client(value: &str) -> Result<u8, String> {
    crate::units::word(value, &[("off", 0), ("on", 1), ("optional", 2), ("optional_no_ca", 3)])
}

pub fn verify_client_missing_ca(verify: u8, client: bool, trusted: bool) -> Option<&'static str> {
    if !(1..=2).contains(&verify) || client { return None }
    if crate::nginx_version::before("1.27") { return Some("no ssl_client_certificate for ssl_verify_client") }
    (!trusted).then_some("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client")
}

pub fn ssl_to(name: &str) -> Option<(usize, &str)> {
    const NAMES: [&str; 14] = ["session_reuse", "certificate", "certificate_key", "certificate_cache", "password_file", "verify", "trusted_certificate", "crl", "verify_depth", "name", "server_name", "protocols", "ciphers", "conf_command"];
    let (module, rest) = ["proxy_ssl_", "grpc_ssl_", "uwsgi_ssl_"].iter().enumerate().find_map(|(i, p)| name.strip_prefix(p).map(|r| (i, r)))?;
    NAMES.contains(&rest).then_some((module, rest))
}

pub fn cert_cache_params(name: &str, args: &[String]) -> Result<Option<[u64; 3]>, String> {
    let (mut values, mut off) = ([("max", 0), ("inactive", 10), ("valid", 60)], false);
    for a in args {
        if a == "off" { off = true; continue; }
        let invalid = format!("invalid parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if name == "max" { Some(value).filter(|v| v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse().ok()).filter(|v| *v > 0) } else { crate::expires::parse_time(value).filter(|v| *v >= 0) }.ok_or(invalid)?;
    }
    if off { return Ok(None); }
    let [max, inactive, valid] = values.map(|v| v.1 as u64);
    if max == 0 { return Err(format!("\"{name}\" must have the \"max\" parameter")); }
    Ok(Some([max, inactive, valid]))
}

pub fn ocsp_zone(value: &str, page_size: u64) -> Result<Option<(String, u64)>, String> {
    if value == "off" { return Ok(None) }
    let zone = value.strip_prefix("shared:").and_then(|z| z.split_once(':')).filter(|(name, _)| !name.is_empty());
    let (name, n) = zone.and_then(|(name, n)| Some((name, size(n).ok()?))).ok_or_else(|| format!("invalid OCSP cache \"{value}\""))?;
    if n < 8 * page_size { return Err(format!("OCSP cache \"{value}\" is too small")) }
    Ok(Some((name.to_string(), n)))
}

pub fn ocsp_responder_addrs(url: Option<&str>, host: &dyn crate::host::Host) -> Result<Vec<core::net::SocketAddr>, String> {
    let Some(url) = url.filter(|u| !u.is_empty()) else { return Ok(Vec::new()) };
    crate::tls_keys::responder_addrs(url, host).map_err(|e| format!("{e} in \"ssl_ocsp_responder\""))
}

pub fn listens_on_a_name(block: &[Directive]) -> bool {
    let inner = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten());
    inner.filter(|d| d.name == "listen").any(|d| d.args.first().is_some_and(|a| listen_name(a).is_some()))
}

pub fn note_keyless(b: &Builder<'_>, [outer, inner]: [&[Directive]; 2], (n, cert): (usize, &Path), inherited: &mut bool) {
    let given = |block: &[Directive]| block.iter().filter(|d| d.name == "ssl_certificate").nth(n).map(|d| d.at.clone());
    let at = match given(inner) {
        Some(at) => at,
        None if std::mem::replace(inherited, true) => return,
        None => given(outer).unwrap_or_default(),
    };
    b.note(&at, format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", crate::tls::shown_in(b.conf_prefix(), cert)))
}

pub fn last_ssl(block: &[Directive]) -> Option<&Directive> {
    block.iter().rfind(|d| d.name == "ssl")
}

pub fn ssl_on(d: Option<&Directive>) -> bool {
    d.and_then(|d| d.args.first()).is_some_and(|a| a.eq_ignore_ascii_case("on"))
}

pub fn bad_variable(b: &Builder<'_>, l: &ReadLevel) -> Option<String> {
    if l.ssl_certificate_key.len() < l.ssl_certificate.len() || !b.all_given(&[Context::Http, Context::HttpServer]) { return None }
    let values = l.ssl_certificate.iter().zip(&l.ssl_certificate_key).flat_map(|(cert, key)| [cert, key]);
    values.map(|v| v.to_string_lossy()).find_map(|v| super::stream::script_variables(&v, &b.block_end, &mut Vec::new()).err())
}

pub fn is_keyless(error: &str) -> bool {
    error.starts_with("no \"ssl_certificate_key\" is defined for ")
}

pub fn ssl_on_certified(b: &Builder<'_>, block: &[Directive], servers: &[ReadServer], end: &str) -> Result<(), String> {
    if b.all_read(&[Context::Http, Context::HttpServer]) { return crate::unknown_variable::certificate_error(block, end).map_or(Ok(()), Err) }
    if since("1.25") { return Ok(()) }
    let outer = last_ssl(block);
    for (nth, (s, d)) in servers.iter().zip(block.iter().filter(|d| d.name == "server")).enumerate() {
        let Some(on) = last_ssl(d.block.as_deref().unwrap_or_default()).or(outer).filter(|d| ssl_on(Some(d))) else { continue };
        let (certs, keys) = (&s.level.ssl_certificate, s.level.ssl_certificate_key.len());
        let what = match certs.last().filter(|_| keys < certs.len()) {
            _ if certs.is_empty() && s.level.ssl_reject_handshake => continue,
            _ if certs.is_empty() => "no \"ssl_certificate\" is defined for the \"ssl\" directive".to_string(),
            _ if keys == 0 => "no \"ssl_certificate_key\" is defined for the \"ssl\" directive".to_string(),
            Some(cert) => format!("no \"ssl_certificate_key\" is defined for certificate \"{}\" and the \"ssl\" directive", crate::tls::shown_in(b.conf_prefix(), cert)),
            None => continue,
        };
        if b.block_read(&[Context::Http], Context::HttpServer, nth) { return Err(format!("{what} in {}", on.at)) }
        b.note(&on.at, what);
    }
    Ok(())
}

pub fn certified(b: &Builder<'_>, block: &[Directive], servers: &[ReadServer]) -> Result<(), String> {
    let at: Vec<&str> = block.iter().filter(|d| d.name == "server").map(|d| d.at.as_str()).collect();
    let has = |s: &ReadServer| !s.level.ssl_certificate.is_empty();
    let tls = |s: &ReadServer| has(s) || s.level.ssl_reject_handshake;
    let one_default = !b.names_noted() || !listens_on_a_name(block) || !servers.iter().any(tls);
    let read = |i: usize| b.block_read(&[Context::Http], Context::HttpServer, i);
    let all_read = b.all_read(&[Context::Http, Context::HttpServer]);
    let certain = |default: usize, marked: bool, i: usize| one_default && (all_read || marked && read(default) && read(i));
    let tcp: Vec<Vec<Socket>> = servers.iter().map(|s| s.sockets.iter().filter(|s| !s.1).map(|s| s.0.clone()).collect()).collect();
    let tcp_defaults: Vec<Vec<Socket>> = servers.iter().map(tcp_defaults).collect();
    let listening: HashMap<&Socket, Vec<usize>> = by_address(tcp.iter().map(|s| &s[..])).into_iter().collect();
    let defaults: HashMap<&Socket, Vec<usize>> = by_address(tcp_defaults.iter().map(|s| &s[..])).into_iter().collect();
    let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
    let (mut found, mut places): (Vec<(usize, bool)>, HashMap<usize, usize>) = (Vec::new(), HashMap::new());
    for (addr, _) in by_address(servers.iter().map(|s| &s.ssl[..])) {
        let on = &listening[addr];
        let default = defaults.get(addr).map_or(on[0], |d| d[0]);
        let missing = if has(&servers[default]) { None } else if !servers[default].level.ssl_reject_handshake { Some(default) } else { on.iter().copied().find(|&i| !tls(&servers[i])) };
        let Some(i) = missing else { continue };
        if !b.analysis { return Err(format!("{what} in {}", at[i])) }
        let place = *places.entry(i).or_insert_with(|| { found.push((i, false)); found.len() - 1 });
        found[place].1 |= certain(default, defaults.contains_key(addr), i);
    }
    let ssl_refused = !found.is_empty();
    for (i, sure) in found { b.note_refusal(at[i], what.into(), what.into(), sure) }
    if since("1.25") { quic_certified(b, &at, servers, &certain, ssl_refused)?; }
    Ok(())
}

fn tcp_defaults(s: &ReadServer) -> Vec<Socket> {
    let mut quic = s.quic_defaults.clone();
    s.defaults.iter().filter(|a| match quic.iter().position(|q| q == *a) { Some(i) => { quic.remove(i); false } None => true }).cloned().collect()
}

fn quic_certified(b: &Builder<'_>, at: &[&str], servers: &[ReadServer], certain: &dyn Fn(usize, bool, usize) -> bool, ssl_refused: bool) -> Result<(), String> {
    let protocols = "\"ssl_protocols\" must enable TLSv1.3 for the \"listen ... quic\" directive";
    let certificate = "no \"ssl_certificate\" is defined for the \"listen ... quic\" directive";
    let tls = |s: &ReadServer| !s.level.ssl_certificate.is_empty() || s.level.ssl_reject_handshake;
    let on_quic = by_address(servers.iter().map(|s| &s.sockets[..])).into_iter().filter(|(socket, _)| socket.1);
    for ((addr, _), on) in on_quic {
        let marked = on.iter().copied().find(|&i| servers[i].quic_defaults.contains(addr));
        let default = marked.unwrap_or(on[0]);
        let level = &servers[default].level;
        let refused = match () {
            _ if !level.ssl_certificate.is_empty() => (!level.ssl_protocols[1]).then_some((default, protocols)),
            _ if ssl_refused => None,
            _ if !level.ssl_reject_handshake => Some((default, certificate)),
            _ => on.iter().copied().find(|&i| !tls(&servers[i])).map(|i| (i, certificate)),
        };
        let Some((i, what)) = refused else { continue };
        if !b.analysis { return Err(format!("{what} in {}", at[i])) }
        b.note_refusal(at[i], what.into(), what.into(), certain(default, marked.is_some(), i));
    }
    Ok(())
}

pub fn small_ssl_buffer(b: &Builder<'_>, l: &ReadLevel) -> Result<(), String> {
    let Some((_, at)) = l.ssl_buffer_size.as_ref().filter(|b| b.0 == 0) else { return Ok(()) };
    let what = "\"ssl_buffer_size\" 0 is not implemented by twinx".to_string();
    if b.analysis { b.note(at, what) } else { return Err(format!("{what} in {at}")) }
    Ok(())
}

impl Builder<'_> {
    fn record_cert_cache(&mut self, d: &Directive) -> Result<usize, String> {
        let id = std::ptr::from_ref(d) as usize;
        self.cert_caches.insert(id, cert_cache_params(&d.name, &d.args)?);
        Ok(id)
    }

    pub fn runtime_ssl_to(&self, plain: &[Vec<String>], at: &str, mut to: ReadSslTo) -> Result<ReadSslTo, String> {
        for entry in plain {
            let Some((name, args)) = entry.split_first() else { continue };
            let Some((_, rest)) = ssl_to(name) else { continue };
            let d = Directive { name: name.clone(), args: args.to_vec(), block: None, at: at.to_string(), end: at.to_string() };
            self.ssl_to(&d, rest, &mut to).map_err(|e| format!("{e} in {at}"))?;
        }
        Ok(to)
    }

    pub fn ssl_directive(&mut self, block: &[Directive], i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { certs, commands, ticket_keys, own_tls, own_commands, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        if let Some((_, e)) = self.zone_clash.as_ref().filter(|c| c.0 == std::ptr::from_ref(d) as usize) { return Err(e.clone()) }
        match d.name.as_str() {
            "ssl_certificate" | "ssl_certificate_key" => {
                let key = d.name == "ssl_certificate_key";
                certs[usize::from(key)].get_or_insert_default().push(if d.args[0].contains('$') { PathBuf::from(&d.args[0]) } else if key { crate::tls::key_path(self.conf_prefix(), &d.args[0]) } else { crate::tls::certificate_path(self.conf_prefix(), &d.args[0]) });
            }
            "ssl_certificate_compression" => level.ssl_certificate_compression = flag(d).map_err(at)?,
            "ssl_ciphers" => level.ssl_ciphers = Some((d.args[0].clone(), d.at.clone())),
            "ssl_protocols" => level.ssl_protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
            "ssl_ecdh_curve" => { self.note_curves(d); level.ssl_ecdh_curve = Some(d.args[0].clone()) }
            "ssl_prefer_server_ciphers" => level.ssl_prefer_server_ciphers = flag(d).map_err(at)?,
            "ssl_reject_handshake" => level.ssl_reject_handshake = flag(d).map_err(at)?,
            "ssl_conf_command" => {
                self.note_option(d);
                commands.get_or_insert_default().push((d.args[0].clone(), if conf_command_file(&d.args[0]) { self.conf_path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() }));
            }
            "ssl_session_ticket_key" => ticket_keys.get_or_insert_default().push(self.conf_path(&d.args[0])),
            "ssl_session_cache" => (level.ssl_sessions.cache, level.ssl_sessions.builtin, level.ssl_sessions.zone) = self.session_cache(d)?,
            "ssl_session_tickets" => level.ssl_sessions.tickets = flag(d).map_err(at)?,
            "ssl_session_timeout" => level.ssl_sessions.timeout = seconds(&d.args[0]).map_err(|_| invalid())?.as_secs(),
            "ssl_early_data" => level.ssl_sessions.early_data = flag(d).map_err(at)?,
            "ssl_password_file" => {
                level.ssl_password_file = Some(self.conf_path(&d.args[0]));
                let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files: vec![(crate::tls_files::Kind::Password, self.conf_path(&d.args[0]), d.at.clone())], passwords: None, stapling: None };
                self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::TlsFiles(load)));
            }
            "ssl_verify_client" => level.ssl_verify_client = verify_client(&d.args[0]).map_err(at)?,
            "ssl_ocsp" => level.ssl_ocsp = crate::units::word(&d.args[0], &[("off", None), ("on", Some(false)), ("leaf", Some(true))]).map_err(at)?,
            "ssl_ocsp_responder" | "ssl_stapling_responder" => {
                let url = Some(d.args[0].clone());
                if d.name == "ssl_ocsp_responder" { level.ssl_ocsp_responder = url } else { level.ssl_stapling_responder = url }
            }
            "ssl_stapling" => level.ssl_stapling = flag(d).map_err(at)?,
            "ssl_stapling_verify" => level.ssl_stapling_verify = flag(d).map_err(at)?,
            "ssl_stapling_file" => level.ssl_stapling_file = Some(self.conf_path(&d.args[0])),
            "ssl_ocsp_cache" => {
                let zone = ocsp_zone(&d.args[0], self.host.page_size()).map_err(at)?;
                if let Some((name, size)) = zone.clone() {
                    let load = Load::OcspZone { name, size, at: d.at.clone() };
                    self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::Tls(load)));
                }
                level.ssl_ocsp_cache = zone.map(|z| z.0);
            }
            "ssl_trusted_certificate" => level.ssl_trusted_certificate = self.optional_path(&d.args[0]),
            "ssl_dhparam" => level.ssl_dhparam = self.optional_path(&d.args[0]),
            "ssl_ech_file" => level.ssl_ech_file = true,
            "ssl_buffer_size" => level.ssl_buffer_size = Some((size(&d.args[0]).map_err(|_| invalid())?, d.at.clone())),
            "ssl_client_certificate" => level.ssl_client_certificate = self.optional_path(&d.args[0]),
            "ssl_crl" => level.ssl_crl = self.optional_path(&d.args[0]),
            "ssl_verify_depth" => level.ssl_verify_depth = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"ssl_verify_depth\" directive", d.args[0])))?,
            "ssl_certificate_cache" => level.ssl_certificate_cache_id = Some(self.record_cert_cache(d).map_err(at)?),
            n if ssl_to(n).is_some() => {
                let (module, rest) = ssl_to(n).unwrap_or_default();
                if rest == "conf_command" && !own_commands[module] { [&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl][module].conf_commands.clear(); own_commands[module] = true; }
                let to = match module { 0 => &mut level.proxy_ssl, 1 => &mut level.grpc_ssl, _ => &mut level.uwsgi_ssl };
                match rest {
                    "protocols" => to.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                    "certificate_cache" => to.certificate_cache_id = Some(self.record_cert_cache(d).map_err(at)?),
                    _ => *to = self.runtime_ssl_to(&[std::iter::once(d.name.clone()).chain(d.args.iter().cloned()).collect()], &d.at, to.clone())?,
                }
                if rest == "password_file" && self.analysis {
                    let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: ["proxy_", "grpc_", "uwsgi_"][module], files: vec![(crate::tls_files::Kind::Password, self.conf_path(&d.args[0]), d.at.clone())], passwords: None, stapling: None };
                    self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::TlsFiles(load)));
                }
                own_tls[module] = true;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! ssl_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub ssl_certificate: Vec<PathBuf>,
    pub ssl_certificate_key: Vec<PathBuf>,
    pub ssl_certificate_compression: bool,
    pub ssl_ciphers: Option<(String, String)>,
    pub ssl_protocols: [bool; 2] = crate::tls_names::default_protocols(),
    pub ssl_prefer_server_ciphers: bool,
    pub ssl_reject_handshake: bool,
    pub ssl_ecdh_curve: Option<String>,
    pub ssl_session_ticket_key: Vec<PathBuf>,
    pub ssl_conf_command: Vec<(String, String)>,
    pub ssl_sessions: crate::tls::SessionOptions,
    pub ssl_certificate_cache: K::CertCache,
    pub ssl_certificate_cache_id: Option<usize>,
    pub ssl_password_file: Option<PathBuf>,
    pub ssl_verify_client: u8,
    pub ssl_trusted_certificate: Option<PathBuf>,
    pub ssl_dhparam: Option<PathBuf>,
    pub ssl_ech_file: bool,
    pub ssl_buffer_size: Option<(u64, String)>,
    pub ssl_client_certificate: Option<PathBuf>,
    pub ssl_crl: Option<PathBuf>,
    pub ssl_verify_depth: K::Size = 1,
    pub ssl_ocsp: Option<bool>,
    pub ssl_ocsp_responder: Option<String>,
    pub ssl_ocsp_cache: Option<String>,
    pub ssl_stapling: bool,
    pub ssl_stapling_file: Option<PathBuf>,
    pub ssl_stapling_responder: Option<String>,
    pub ssl_stapling_verify: bool,
    pub proxy_ssl: SslToOf<K>,
    pub grpc_ssl: SslToOf<K>,
    pub uwsgi_ssl: SslToOf<K>,
} } }

#[cfg(test)]
mod tests {
    use crate::nginx_version::VERSIONS;

    fn ocsp_error(minor: &str, block: &str, outer: &str, inner: &str) -> Option<String> {
        let tls = "ssl_certificate a.crt; ssl_certificate_key a.key; ssl_client_certificate a.crt; ssl_verify_client on;";
        let text = format!("events {{ }}\n{block} {{\n{outer}\nserver {{\nlisten 8443 ssl; {tls}\n{inner}\nreturn 200;\n}}\n}}\n");
        crate::report::tests::checked_at(minor, &text).error.map(|e| e.to_string())
    }

    fn ocsp_blocks() -> impl Iterator<Item = (&'static str, &'static str)> {
        let stream = |v: &&'static crate::nginx_version::NginxVersion| crate::nginx_version::with(Some(v), || crate::nginx_version::since("1.27"));
        let http = VERSIONS.iter().filter(|v| v.minor != "1.18").map(|v| (v.minor, "http"));
        http.chain(VERSIONS.iter().filter(stream).map(|v| (v.minor, "stream")))
    }

    #[test]
    fn a_bad_ocsp_cache_is_refused_where_it_stands() {
        for (minor, block) in ocsp_blocks() {
            for (value, expected) in [
                ("shared:ocsp:1k", Some("OCSP cache \"shared:ocsp:1k\" is too small")),
                ("shared:ocsp:32767", Some("OCSP cache \"shared:ocsp:32767\" is too small")),
                ("shared:ocsp:32k", None),
                ("off", None),
                ("ocsp:1m", Some("invalid OCSP cache \"ocsp:1m\"")),
                ("shared:", Some("invalid OCSP cache \"shared:\"")),
                ("shared:ocsp", Some("invalid OCSP cache \"shared:ocsp\"")),
                ("shared:ocsp:", Some("invalid OCSP cache \"shared:ocsp:\"")),
                ("shared::1m", Some("invalid OCSP cache \"shared::1m\"")),
                ("shared:ocsp:x", Some("invalid OCSP cache \"shared:ocsp:x\"")),
                ("shared:a:b:1m", Some("invalid OCSP cache \"shared:a:b:1m\"")),
                ("builtin", Some("invalid OCSP cache \"builtin\"")),
            ] {
                let line = format!("ssl_ocsp_cache {value};");
                let at = |n: u32| expected.map(|e| format!("{e} in /c/t.conf:{n}"));
                assert_eq!(ocsp_error(minor, block, &line, ""), at(3), "{minor} {block} {value}");
                assert_eq!(ocsp_error(minor, block, "", &line), at(6), "{minor} {block} {value}");
            }
        }
    }

    #[test]
    fn a_bad_ocsp_responder_is_refused_without_a_line_when_ocsp_is_on() {
        for (minor, block) in ocsp_blocks() {
            for (url, expected) in [
                ("https://127.0.0.1/", Some("invalid URL prefix in OCSP responder \"https://127.0.0.1/\"")),
                ("http://", Some("invalid URL prefix in OCSP responder \"http://\"")),
                ("http://127.0.0.1:99999/", Some("invalid port in OCSP responder \"127.0.0.1:99999/\"")),
                ("http://127.0.0.1:0/", Some("invalid port in OCSP responder \"127.0.0.1:0/\"")),
                ("http:///x", Some("no host in OCSP responder \"/x\"")),
                ("HTTP://127.0.0.1:8082/", None),
                ("\"\"", None),
            ] {
                let expected = expected.map(|e| format!("{e} in \"ssl_ocsp_responder\""));
                let line = format!("ssl_ocsp_responder {url};");
                assert_eq!(ocsp_error(minor, block, &line, "ssl_ocsp on;"), expected, "{minor} {block} {url}");
                assert_eq!(ocsp_error(minor, block, "ssl_ocsp on;", &line), expected, "{minor} {block} {url}");
                assert_eq!(ocsp_error(minor, block, "", &line), None, "{minor} {block} {url}");
            }
        }
    }

    fn error(minor: &str, http: &str) -> Option<String> {
        crate::report::tests::checked_at(minor, &format!("events {{ }}\nhttp {{\n{http}\n}}\n")).error.map(|e| e.to_string())
    }

    #[test]
    fn a_bad_variable_in_a_certificate_or_its_key_is_refused_at_the_end_of_http() {
        let invalid = Some("invalid variable name in /c/t.conf:4");
        let (bad_cert, bad_key) = ("ssl_certificate a$; ssl_certificate_key k;", "ssl_certificate c; ssl_certificate_key a$;");
        for v in VERSIONS {
            for pair in [bad_cert, bad_key] {
                for (http, expected) in [
                    (format!("server {{ listen 8443 ssl; {pair} }}"), invalid),
                    (format!("{pair} server {{ listen 8443 ssl; }}"), invalid),
                    (format!("server {{ listen 8080; {pair} }}"), invalid),
                    (format!("server {{ {pair} ssl_verify_client on; }}"), invalid),
                    (format!("server {{ {pair} }} server {{ ssl_certificate c; }}"), invalid),
                    (format!("server {{ ssl_certificate c; }} server {{ {pair} }}"), Some("no \"ssl_certificate_key\" is defined for certificate \"c\"")),
                    (format!("server {{ {pair} location /a {{ }} location /a {{ }} }}"), invalid),
                    (format!("server {{ {pair} nosuch on; }}"), Some("unknown directive \"nosuch\" in /c/t.conf:3")),
                    (format!("{pair} server {{ ssl_certificate $ssl_server_name; ssl_certificate_key $ssl_server_name; }}"), None),
                ] {
                    assert_eq!(error(v.minor, &http).as_deref(), expected, "{} {http}", v.minor);
                }
            }
        }
    }

    #[test]
    fn a_bad_variable_in_a_certificate_is_refused_beside_a_mask_that_matches_no_file() {
        let pair = "ssl_certificate a$; ssl_certificate_key k;";
        let invalid = "invalid variable name in /c/t.conf:4";
        for v in VERSIONS {
            let error = |include: &str, http: String| {
                let text = format!("events {{ }}\nhttp {{\n{}\n}}\n", http.replace("MASK", include));
                crate::nginx_version::with(Some(v), || crate::report::tests::checked_uploaded(&text, Vec::new())).error.map(|e| e.to_string())
            };
            for http in [format!("MASK server {{ listen 8443 ssl; {pair} }}"), format!("server {{ listen 8443 ssl; {pair} MASK }}")] {
                assert_eq!(error("include /d/*.conf;", http.clone()).as_deref(), Some(invalid), "{} {http}", v.minor);
                assert_eq!(error("include /d/a.conf;", http.clone()), None, "{} {http}", v.minor);
            }
        }
    }

    #[test]
    fn a_bad_variable_in_a_certificate_comes_before_the_ciphers_until_1_20() {
        for v in VERSIONS {
            let variable = ["1.18", "1.19", "1.20"].contains(&v.minor);
            for pair in ["ssl_certificate a$; ssl_certificate_key k;", "ssl_certificate c; ssl_certificate_key a$;"] {
                let found = error(v.minor, &format!("server {{ listen 8443 ssl; {pair} ssl_ciphers NOSUCH; }}")).unwrap();
                assert_eq!(found.starts_with("invalid variable name"), variable, "{} {pair} {found}", v.minor);
                assert_eq!(found.starts_with("SSL_CTX_set_cipher_list(\"NOSUCH\") failed"), !variable, "{} {pair} {found}", v.minor);
            }
        }
    }

    #[test]
    fn ssl_on_needs_no_certificate_when_the_handshake_is_rejected() {
        let missing = Some("no \"ssl_certificate\" is defined for the \"ssl\" directive in /c/t.conf:3");
        for minor in ["1.19", "1.20", "1.21", "1.22", "1.23", "1.24"] {
            for (http, expected) in [
                ("server { ssl on; ssl_reject_handshake on; }", None),
                ("ssl on; server { ssl_reject_handshake on; }", None),
                ("ssl_reject_handshake on; server { ssl on; }", None),
                ("server { ssl on; ssl_reject_handshake off; }", missing),
                ("ssl_reject_handshake on; server { ssl on; ssl_reject_handshake off; }", missing),
                ("server { ssl on; ssl_reject_handshake on; } server { ssl on; }", missing),
            ] {
                assert_eq!(error(minor, http).as_deref(), expected, "{minor} {http}");
            }
        }
    }
}
