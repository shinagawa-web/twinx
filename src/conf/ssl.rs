use super::*;
pub(super) use super::tls_load::*;

pub(super) const SSL_DIRECTIVES: &[Spec] = &[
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
pub(super) const SSL_NOTES: &[(&str, &str, &str)] = &[
    (
        "differs",
        "ssl_protocols SSLv2` / `SSLv3` / `TLSv1` / `TLSv1.1",
        "twinx has only TLS 1.2 and TLS 1.3. Both accept these values; nginx's OpenSSL has no SSLv2 or SSLv3 and keeps TLS 1.0 and 1.1 off at its default security level, so a TLS 1.0 or 1.1 client gets a handshake failure from either. nginx serves such a client when `ssl_ciphers` or `ssl_conf_command CipherString` lowers the level with `@SECLEVEL=0`; twinx refuses that list as not implemented (`harness/nginx-tests/extra/twinx_ssl_protocols_legacy.t`).",
    ),
    (
        "validated",
        "ssl_dhparam",
        "in http, stream and mail, nginx uses the DH parameters only for DHE suites, which rustls has not; with ECDHE the answers are the same. In a server that does TLS, twinx refuses what nginx refuses, with nginx's errors: a missing or unreadable file, a file of no DH parameters, and parameters below the 2048 bits OpenSSL's default security level asks for. A server whose `ssl_ciphers` allows only DHE suites with TLS 1.3 off would be left with none, so twinx refuses it as not implemented; with TLS 1.3 on it offers the TLS 1.3 suites alone (`harness/nginx-tests/extra/twinx_ssl_dhparam.t`).",
    ),
    (
        "differs",
        "ssl_ciphers",
        "in http, stream and mail, rustls offers for TLS 1.2 only ECDHE suites with AES-GCM or ChaCha20-Poly1305, over the X25519, P-256 and P-384 groups; RSA key exchange, CBC, CCM, ARIA, CAMELLIA and DHE suites and the X448 and P-521 groups are not available, so twinx offers only the suites of the list it has. A TLS 1.2 client that offers only the others, such as IE 11 on Windows 7 or 8.1 with an RSA certificate or Safari 6 to 8, connects to nginx but not to twinx (`harness/nginx-tests/extra/twinx_ssl_legacy_clients.t`). A list left with none of the suites rustls has gives the TLS 1.3 suites alone with TLS 1.3 on, and is refused as not implemented with TLS 1.3 off.",
    ),
];

macro_rules! ssl_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub ssl_certificate: Vec<PathBuf>,
    pub ssl_certificate_key: Vec<PathBuf>,
    pub ssl_certificate_compression: bool,
    pub ssl_ciphers: Option<(String, String)>,
    pub ssl_protocols: [bool; 2] = [true, true],
    pub ssl_prefer_server_ciphers: bool,
    pub ssl_reject_handshake: bool,
    pub ssl_ecdh_curve: Option<String>,
    pub ssl_session_ticket_key: Vec<PathBuf>,
    pub ssl_conf_command: Vec<(String, String)>,
    pub ssl_sessions: ssl::SessionOptions,
    pub ssl_certificate_cache: K::CertCache,
    pub ssl_certificate_cache_id: Option<usize>,
    pub ssl_password_file: Option<PathBuf>,
    pub ssl_verify_client: u8,
    pub ssl_trusted_certificate: Option<PathBuf>,
    pub ssl_dhparam: Option<PathBuf>,
    pub ssl_buffer_size: Option<(u64, String)>,
    pub ssl_client_certificate: Option<PathBuf>,
    pub ssl_crl: Option<PathBuf>,
    pub ssl_verify_depth: usize = 1,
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

pub(super) fn verify_client(value: &str) -> Result<u8, String> {
    let i = ["off", "on", "optional", "optional_no_ca"].iter().position(|v| *v == value);
    i.map(|i| i as u8).ok_or_else(|| format!("invalid value \"{value}\" in \"ssl_verify_client\" directive, it must be \"on\", \"off\", \"optional\" or \"optional_no_ca\""))
}

pub(super) fn ssl_to(name: &str) -> Option<(usize, &str)> {
    const NAMES: [&str; 14] = ["session_reuse", "certificate", "certificate_key", "certificate_cache", "password_file", "verify", "trusted_certificate", "crl", "verify_depth", "name", "server_name", "protocols", "ciphers", "conf_command"];
    let (module, rest) = ["proxy_ssl_", "grpc_ssl_", "uwsgi_ssl_"].iter().enumerate().find_map(|(i, p)| name.strip_prefix(p).map(|r| (i, r)))?;
    NAMES.contains(&rest).then_some((module, rest))
}

pub(super) fn cert_cache_of([max, inactive, valid]: [u64; 3]) -> Arc<crate::tls::CertCache> {
    Arc::new(crate::tls::CertCache::new(max as usize, valid, inactive))
}

pub(super) fn cert_cache_params(name: &str, args: &[String]) -> Result<Option<[u64; 3]>, String> {
    let mut values = [("max", 0), ("inactive", 10), ("valid", 60)];
    for a in args {
        if a == "off" { return Ok(None); }
        let invalid = format!("invalid parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if name == "max" { value.parse().ok().filter(|v| *v > 0) } else { crate::expires::parse_time(value).filter(|v| *v >= 0) }.ok_or(invalid)?;
    }
    let [max, inactive, valid] = values.map(|v| v.1 as u64);
    if max == 0 { return Err(format!("\"{name}\" must have the \"max\" parameter")); }
    Ok(Some([max, inactive, valid]))
}

pub(super) fn server_conf_commands(directive: &str, commands: &[(String, String)], options: &mut crate::tls::Options) -> Result<[Vec<PathBuf>; 2], String> {
    let done = conf_commands(directive, commands, &mut options.protocols)?;
    if let Some(on) = done.tickets { options.sessions.tickets = on }
    if let Some(on) = done.prefer { options.prefer = on }
    if let Some(on) = done.ktls { options.ktls = on }
    if done.ciphers.is_some() { options.ciphers = done.ciphers }
    if done.groups.is_some() { options.curves = done.groups }
    if done.tls13.is_some() { options.tls13 = done.tls13 }
    Ok(done.files)
}

pub(super) fn ocsp_zone(value: &str) -> Result<Option<(String, u64)>, String> {
    if value == "off" { return Ok(None) }
    let zone = value.strip_prefix("shared:").and_then(|z| z.rsplit_once(':')).filter(|(name, n)| !name.is_empty() && size(n).is_ok());
    let (name, n) = zone.ok_or_else(|| format!("invalid value \"{value}\""))?;
    Ok(Some((name.to_string(), size(n)?)))
}

pub(super) fn certified(b: &Builder<'_>, servers: &[ReadServer], at: &[&str]) -> Result<(), String> {
    let mut noted = std::collections::HashSet::new();
    let has = |s: &ReadServer| !s.level.ssl_certificate.is_empty();
    for addr in servers.iter().flat_map(|s| &s.ssl) {
        let on: Vec<usize> = (0..servers.len()).filter(|&i| servers[i].listen.contains(addr)).collect();
        let default = on.iter().copied().find(|&i| servers[i].defaults.contains(addr)).unwrap_or(on[0]);
        let missing = if has(&servers[default]) { None } else if !servers[default].level.ssl_reject_handshake { Some(default) } else { on.into_iter().find(|&i| !has(&servers[i]) && !servers[i].level.ssl_reject_handshake) };
        let Some(i) = missing else { continue };
        let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
        if !b.analysis { return Err(format!("{what} in {}", at[i])) }
        if noted.insert(i) { b.note(at[i], what.into()) }
    }
    Ok(())
}

pub(super) fn small_ssl_buffer(b: &Builder<'_>, l: &ReadLevel) -> Result<(), String> {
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

    pub(super) fn runtime_ssl_to(&self, plain: &[Vec<String>], at: &str, mut to: ReadSslTo) -> Result<ReadSslTo, String> {
        for entry in plain {
            let Some((name, args)) = entry.split_first() else { continue };
            let Some((_, rest)) = ssl_to(name) else { continue };
            let d = Directive { name: name.clone(), args: args.to_vec(), block: None, at: at.to_string(), end: at.to_string() };
            self.ssl_to(&d, rest, &mut to).map_err(|e| format!("{e} in {at}"))?;
        }
        Ok(to)
    }

    pub(super) fn ssl_directive(&mut self, block: &[Directive], i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { certs, commands, ticket_keys, own_tls, own_commands, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "ssl_certificate" | "ssl_certificate_key" => {
                let key = d.name == "ssl_certificate_key";
                certs[usize::from(key)].get_or_insert_default().push(match (key, d.args[0].contains('$')) { (true, true) => PathBuf::from(&d.args[0]), (true, false) => crate::tls::key_path(self.prefix, &d.args[0]), _ => self.path(&d.args[0]) });
            }
            "ssl_certificate_compression" => level.ssl_certificate_compression = flag(d).map_err(at)?,
            "ssl_ciphers" => level.ssl_ciphers = Some((d.args[0].clone(), d.at.clone())),
            "ssl_protocols" => level.ssl_protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
            "ssl_ecdh_curve" => level.ssl_ecdh_curve = Some(d.args[0].clone()),
            "ssl_prefer_server_ciphers" => level.ssl_prefer_server_ciphers = flag(d).map_err(at)?,
            "ssl_reject_handshake" => level.ssl_reject_handshake = flag(d).map_err(at)?,
            "ssl_conf_command" => commands.get_or_insert_default().push((d.args[0].clone(), if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() })),
            "ssl_session_ticket_key" => ticket_keys.get_or_insert_default().push(self.path(&d.args[0])),
            "ssl_session_cache" => (level.ssl_sessions.cache, level.ssl_sessions.builtin, level.ssl_sessions.zone) = self.session_cache(d)?,
            "ssl_session_tickets" => level.ssl_sessions.tickets = flag(d).map_err(at)?,
            "ssl_session_timeout" => level.ssl_sessions.timeout = seconds(&d.args[0]).map_err(|_| invalid())?.as_secs(),
            "ssl_early_data" => level.ssl_sessions.early_data = flag(d).map_err(at)?,
            "ssl_password_file" => level.ssl_password_file = Some(self.path(&d.args[0])),
            "ssl_verify_client" => level.ssl_verify_client = verify_client(&d.args[0]).map_err(at)?,
            "ssl_ocsp" => level.ssl_ocsp = [("off", None), ("on", Some(false)), ("leaf", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"ssl_ocsp\" directive, it must be \"on\", \"off\" or \"leaf\"", d.args[0])))?.1,
            "ssl_ocsp_responder" | "ssl_stapling_responder" => {
                let url = Some(d.args[0].clone());
                if d.name == "ssl_ocsp_responder" { level.ssl_ocsp_responder = url } else { level.ssl_stapling_responder = url }
            }
            "ssl_stapling" => level.ssl_stapling = flag(d).map_err(at)?,
            "ssl_stapling_verify" => level.ssl_stapling_verify = flag(d).map_err(at)?,
            "ssl_stapling_file" => level.ssl_stapling_file = Some(self.path(&d.args[0])),
            "ssl_ocsp_cache" => {
                let zone = ocsp_zone(&d.args[0]).map_err(at)?;
                if let Some((name, size)) = zone.clone() {
                    let load = Load::OcspZone { name, size, at: d.at.clone() };
                    self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::Tls(load)));
                }
                level.ssl_ocsp_cache = zone.map(|z| z.0);
            }
            "ssl_trusted_certificate" => level.ssl_trusted_certificate = Some(self.path(&d.args[0])),
            "ssl_dhparam" => level.ssl_dhparam = Some(self.path(&d.args[0])),
            "ssl_buffer_size" => level.ssl_buffer_size = Some((size(&d.args[0]).map_err(|_| invalid())?, d.at.clone())),
            "ssl_client_certificate" => level.ssl_client_certificate = Some(self.path(&d.args[0])),
            "ssl_crl" => level.ssl_crl = Some(self.path(&d.args[0])),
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
                own_tls[module] = true;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_keys_are_not_joined_with_the_prefix() {
        let joined = |k: &str| crate::tls::key_path(std::path::Path::new("/p"), k);
        assert_eq!(joined("engine:pkcs11:id_00"), PathBuf::from("engine:pkcs11:id_00"));
        assert_eq!(joined("store:pkcs11:token=NginxZero;object=nx_key_0"), PathBuf::from("store:pkcs11:token=NginxZero;object=nx_key_0"));
        assert_eq!(joined("store:file:/d/a.key"), PathBuf::from("store:file:/d/a.key"));
        assert_eq!(joined("localhost.key"), PathBuf::from("/p/localhost.key"));
        assert_eq!(joined("keys/engine:a.key"), PathBuf::from("/p/keys/engine:a.key"));
        assert_eq!(joined("/k/a.key"), PathBuf::from("/k/a.key"));
    }
}

pub type ClientSlot = Arc<std::sync::OnceLock<Arc<rustls::ClientConfig>>>;

pub(super) fn client_slots(count: usize) -> Vec<ClientSlot> {
    (0..count).map(|_| ClientSlot::default()).collect()
}

impl SslTo {
    pub fn client(&self) -> Option<&Arc<rustls::ClientConfig>> {
        self.tls.as_ref()?.get()
    }
}

fn client(load: &ClientLoad) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    match configured(load) {
        Ok(tls) => Ok(Some(tls)),
        Err(e) if load.used => Err(e),
        Err(_) => Ok(None),
    }
}

fn configured(load: &ClientLoad) -> Result<Arc<rustls::ClientConfig>, String> {
    let (verify, trusted, crl, depth) = &load.verify;
    let password = load.password.as_deref();
    let certificate = || match load.fixed.as_ref().filter(|_| *verify || !load.commands.is_empty()) {
        Some((cert, key)) => crate::tls::client((true, true, [true, true]), Some((cert.as_path(), key.as_path(), password)), None).map(drop),
        None => Ok(()),
    };
    let (plan, verify) = planned(load, certificate, || verify.then(|| crate::tls::verify(trusted.as_deref(), crl.as_deref(), *depth)).transpose())?;
    let cert = plan.files.as_ref().map(|(c, k)| (c.as_path(), k.as_path(), password));
    let commanded = crate::tls::Commanded { suites: plan.suites, groups: plan.groups, no_tickets: plan.no_tickets, ktls: plan.ktls };
    crate::tls::client_suites((load.reuse, load.server_name, plan.protocols), commanded, cert, verify)
}

impl SessionOptions {
    pub(super) fn of(s: &crate::tls::Sessions, zone: Option<String>) -> SessionOptions {
        SessionOptions { tickets: s.tickets, cache: s.cache, builtin: s.builtin, zone, timeout: s.timeout, early_data: s.early_data }
    }
}

impl ServerOptions {
    pub(super) fn build(self, zones: &super::plain::BuiltSessionZones) -> crate::tls::Options {
        let s = self.sessions;
        let sessions = crate::tls::Sessions { tickets: s.tickets, cache: s.cache, builtin: s.builtin, zone: s.zone.and_then(|name| zones.get(&name).cloned()), timeout: s.timeout, early_data: s.early_data };
        crate::tls::Options { verify: self.verify, sessions, compress: self.compress, ciphers: self.ciphers, protocols: self.protocols, prefer: self.prefer, curves: self.curves, crl: self.crl, depth: self.depth, ocsp: self.ocsp, ticket_keys: self.ticket_keys, stapling: self.stapling, client_ca: self.client_ca, tls13: None, ktls: false }
    }
}

fn commanded_server(load: ServerLoad, commands: &[(String, String)], strict: bool, dhparam: Option<PathBuf>, cache: Option<usize>, names: &crate::vars::Names, built: &Built) -> Result<Option<crate::tls::ServerTls>, String> {
    let ServerLoad { mut files, passwords, named, trust, options } = load;
    let mut options = options.build(&built.session_zones);
    let named = named.map(|prefix| (cache.and_then(|id| built.cert_caches.get(&id).cloned().flatten()), prefix));
    let plain = options.clone();
    let extra = match server_conf_commands("ssl_conf_command", commands, &mut options) {
        Err(_) if !strict => Ok([Vec::new(), Vec::new()]),
        r => r,
    };
    let trust: Vec<&Path> = trust.iter().map(PathBuf::as_path).collect();
    let variable = |files: &[(PathBuf, PathBuf)]| files.iter().any(|(cert, key)| [cert, key].iter().any(|p| p.to_string_lossy().contains('$')));
    let later = !extra.as_ref().is_ok_and(|e| e[0].is_empty());
    if later && !files.is_empty() && !variable(&files) {
        let first: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
        crate::tls::server((&first, passwords.as_deref()), None, &trust, plain)?;
    }
    if let Some(file) = dhparam.as_ref().filter(|_| later) { crate::tls::dhparam(file)? }
    let extra = extra?;
    files.extend(extra[0].iter().cloned().zip(extra[1].iter().cloned()));
    let named = named.filter(|_| variable(&files));
    let files: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
    let named = named.as_ref().map(|(cache, prefix)| (cache.clone(), prefix.as_path(), names));
    let tls = (!files.is_empty()).then(|| crate::tls::server((&files, passwords.as_deref()), named, &trust, options)).transpose()?;
    if let Some(file) = dhparam.filter(|_| !later) { crate::tls::dhparam(&file)? }
    Ok(tls)
}

#[derive(Default)]
pub(super) struct Built {
    cert_caches: super::plain::BuiltCertCaches,
    quic_keys: super::quic::BuiltKeys,
    limit_zones: crate::limit::Zones,
    session_zones: super::plain::BuiltSessionZones,
    logs: Vec<Arc<crate::log::Log>>,
    clients: Vec<ClientSlot>,
    stream_clients: Vec<ClientSlot>,
    servers: Vec<Option<crate::tls::ServerTls>>,
    mail: Vec<(usize, Arc<crate::tls::ServerTls>)>,
    stream: Vec<(usize, Arc<crate::tls::ServerTls>)>,
}

impl Built {
    pub(super) fn with_cert_caches(cert_caches: super::plain::BuiltCertCaches) -> Built {
        Built { cert_caches, ..Built::default() }
    }

    pub(super) fn with_quic_keys(self, quic_keys: super::quic::BuiltKeys) -> Built {
        Built { quic_keys, ..self }
    }

    pub(super) fn with_limit_zones(self, limit_zones: crate::limit::Zones) -> Built {
        Built { limit_zones, ..self }
    }

    pub(super) fn limit_zones(&self) -> &crate::limit::Zones {
        &self.limit_zones
    }

    pub(super) fn with_session_zones(self, session_zones: super::plain::BuiltSessionZones) -> Built {
        Built { session_zones, ..self }
    }

    pub(super) fn with_clients(self, clients: Vec<ClientSlot>, stream_clients: Vec<ClientSlot>) -> Built {
        Built { clients, stream_clients, ..self }
    }

    pub(super) fn session_zones(&self) -> &super::plain::BuiltSessionZones {
        &self.session_zones
    }

    pub(super) fn with_logs(self, logs: Vec<Arc<crate::log::Log>>) -> Built {
        Built { logs, ..self }
    }

    pub(super) fn logs(&self) -> &[Arc<crate::log::Log>] {
        &self.logs
    }

    pub(super) fn quic_keys(&self) -> &super::quic::BuiltKeys {
        &self.quic_keys
    }

    pub(super) fn install(self, config: &mut Config) {
        for (server, tls) in config.servers.iter_mut().zip(self.servers) { server.tls = tls; }
        for (index, tls) in self.mail {
            if let Some(server) = config.mail.get_mut(index).and_then(Arc::get_mut) { server.tls = Some(tls) }
        }
        for (index, tls) in self.stream {
            if let Some(server) = config.stream.get_mut(index).and_then(Arc::get_mut) { server.tls = Some(tls) }
        }
    }
}

impl Load {
    pub(super) fn run_into(self, names: &crate::vars::Names, built_tls: &mut Built) -> Result<(), String> {
        match self {
            Load::Ciphers { .. } | Load::StreamCiphers { .. } | Load::Refused { .. } | Load::Commands { .. } => self.check(),
            Load::Client { ref load, .. } if load.analyzing => self.check(),
            Load::StreamClient { ref load, .. } if load.analyzing => self.check(),
            Load::Dhparam(file) => crate::tls::dhparam(&file),
            Load::Server { load, commands, strict, dhparam, cache } => {
                let built = commanded_server(*load, &commands, strict, dhparam, cache, names, built_tls)?;
                built_tls.servers.push(built);
                Ok(())
            }
            Load::Client { load, id, after } => {
                let built = match after.and_then(|a| built_tls.clients.get(a)).and_then(|a| a.get()) {
                    Some(config) => Some(config.clone()),
                    None => client(&load)?,
                };
                if let Some((slot, config)) = built_tls.clients.get(id).zip(built) { let _ = slot.set(config); }
                Ok(())
            }
            Load::OcspZone { name, size, at } => crate::ocsp::zone(&name, size).map_err(|e| format!("{e} in {at}")),
            Load::Mail(l) => {
                let MailLoad { index, ciphers, commands, alpn, server } = *l;
                let ServerLoad { mut files, passwords, trust, options, .. } = server;
                let mut options = options.build(&built_tls.session_zones);
                if let Some((list, at)) = ciphers {
                    crate::tls_names::server_ciphers(&list, options.protocols).map_err(|e| format!("{e} in {at}"))?;
                    options.ciphers = Some(list);
                }
                let extra = server_conf_commands("ssl_conf_command", &commands, &mut options)?;
                files.extend(extra[0].iter().cloned().zip(extra[1].iter().cloned()));
                let files: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
                let trust: Vec<&Path> = trust.iter().map(PathBuf::as_path).collect();
                let tls = crate::tls::server((&files, passwords.as_deref()), None, &trust, options)?.with_alpn(alpn);
                built_tls.mail.push((index, Arc::new(tls)));
                Ok(())
            }
            Load::Stream(l) => {
                let StreamLoad { index, alpn, cache, commands, dhparam, conflict, server } = *l;
                if let Some((conflict, error)) = conflict {
                    commanded_server(server.before(conflict), &[], true, dhparam.filter(|_| conflict == Conflict::Stapling), cache, names, built_tls)?;
                    return Err(error)
                }
                if let Some(tls) = commanded_server(server, &commands, true, dhparam, cache, names, built_tls)? { built_tls.stream.push((index, Arc::new(tls.with_alpns(alpn)))) }
                Ok(())
            }
            Load::StreamClient { load, id } => {
                let slot = built_tls.stream_clients.get(id);
                if slot.is_some_and(|s| s.get().is_some()) { return Ok(()) }
                let config = configured(&(*load).into())?;
                if let Some(slot) = slot { let _ = slot.set(config); }
                Ok(())
            }
        }
    }
}
