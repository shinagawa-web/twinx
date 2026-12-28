use super::*;
use super::tls_load::*;
use crate::tls::{Client, Passwords};

pub(super) fn cert_cache_of([max, inactive, valid]: [u64; 3]) -> Arc<crate::tls::CertCache> {
    Arc::new(crate::tls::CertCache::new(max as usize, valid, inactive))
}

pub(super) fn server_conf_commands(directive: &str, commands: &[(String, String)], options: &mut crate::tls::Options) -> Result<[Vec<PathBuf>; 3], String> {
    let done = conf_commands(directive, commands, &mut options.protocols)?;
    if let Some(on) = done.tickets { options.sessions.tickets = on }
    if let Some(on) = done.prefer { options.prefer = on }
    if let Some(on) = done.ktls { options.ktls = on }
    if done.ciphers.is_some() { options.ciphers = done.ciphers }
    if done.groups.is_some() { options.curves = done.groups }
    if done.tls13.is_some() { options.tls13 = done.tls13 }
    Ok(done.files)
}

pub type ClientSlot = Arc<std::sync::OnceLock<Client>>;

pub(super) fn client_slots(count: usize) -> Vec<ClientSlot> {
    (0..count).map(|_| ClientSlot::default()).collect()
}

fn client(load: &ClientLoad, built: &mut Built) -> Result<Option<Client>, String> {
    match configured(load, built) {
        Ok(tls) => Ok(Some(tls)),
        Err(e) if load.used => Err(e),
        Err(_) => Ok(None),
    }
}

fn configured(load: &ClientLoad, built: &mut Built) -> Result<Client, String> {
    let (verify, trusted, crl, depth) = &load.verify;
    let passwords = built.passwords(load.password.as_deref())?;
    let password = passwords.as_deref();
    let certificate = || match load.fixed.as_ref().filter(|_| *verify || !load.commands.is_empty()) {
        Some((cert, key)) => crate::tls::client((true, true, [true, true]), Some((cert.as_path(), key.as_path(), password)), None).map(drop),
        None => Ok(()),
    };
    let (plan, verify) = planned(load, certificate, || verify.then(|| crate::tls::verify(trusted.as_deref(), crl.as_deref(), *depth as usize)).transpose())?;
    let cert = plan.files.as_ref().map(|(c, k)| (c.as_path(), k.as_path(), password));
    let commanded = crate::tls::Commanded { suites: plan.suites, groups: plan.groups, no_tickets: plan.no_tickets, ktls: plan.ktls };
    let config = crate::tls::client_suites((load.reuse, load.server_name, plan.protocols), commanded, cert, verify)?;
    Ok((config, passwords))
}

pub(super) fn built_options(options: ServerOptions, zones: &super::plain_build::BuiltSessionZones) -> crate::tls::Options {
    let s = options.sessions;
    let sessions = crate::tls::Sessions { tickets: s.tickets, cache: s.cache, builtin: s.builtin as usize, zone: s.zone.and_then(|name| zones.get(&name).cloned()), timeout: s.timeout, early_data: s.early_data, unnamed: None };
    crate::tls::Options { verify: options.verify, sessions, compress: options.compress, ciphers: options.ciphers, protocols: options.protocols, prefer: options.prefer, curves: options.curves, crl: options.crl, depth: options.depth as usize, ocsp: options.ocsp, ticket_keys: options.ticket_keys, stapling: options.stapling, client_ca: options.client_ca, tls13: None, ktls: false }
}

fn commanded_server(load: ServerLoad, commands: &[(String, String)], strict: bool, dhparam: Option<PathBuf>, cache: Option<usize>, names: &crate::vars::Names, built: &mut Built) -> Result<Option<crate::tls::ServerTls>, String> {
    let ServerLoad { mut files, passwords, named, trust, options } = load;
    let passwords = built.passwords(passwords.as_deref().filter(|_| !files.is_empty() || !commands.is_empty()))?;
    let mut options = built_options(options, &built.session_zones);
    let named = named.map(|prefix| (cache.and_then(|id| built.cert_caches.get(&id).cloned().flatten()), prefix));
    let plain = options.clone();
    let extra = match server_conf_commands("ssl_conf_command", commands, &mut options) {
        Err(_) if !strict => Ok([Vec::new(), Vec::new(), Vec::new()]),
        r => r,
    };
    let sessions = &mut options.sessions;
    if built.many_workers && sessions.early_data && sessions.tickets && sessions.zone.is_none() {
        sessions.zone = Some(crate::tls::unnamed_zone()?);
        sessions.unnamed = Some(built.servers.len());
    }
    let trust: Vec<&Path> = trust.iter().map(PathBuf::as_path).collect();
    let variable = |files: &[(PathBuf, PathBuf)]| files.iter().any(|(cert, key)| [cert, key].iter().any(|p| p.to_string_lossy().contains('$')));
    let later = !extra.as_ref().is_ok_and(|e| e[0].is_empty());
    let mut said = None;
    if later && !files.is_empty() && !variable(&files) {
        let first: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
        said = Some(crate::tls::server((&first, passwords.as_ref()), None, &trust, plain)?.warnings);
    }
    if let Some(file) = dhparam.as_ref().filter(|_| later) { crate::tls::dhparam(file)? }
    let first = said.is_some();
    if let Some(mut said) = said { built.warnings.append(&mut said) }
    let extra = extra?;
    if strict && !variable(&files) { crate::tls::conf_command_files(&extra)? }
    if strict && !extra[2].is_empty() { return Err(twinx_engine::tls_names::chain_ca_file_refused("ssl_conf_command")) }
    files.extend(extra[0].iter().cloned().zip(extra[1].iter().cloned()));
    let named = named.filter(|_| variable(&files));
    let files: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
    let named = named.as_ref().map(|(cache, prefix)| (cache.clone(), prefix.as_path(), names));
    let certless = files.is_empty() && strict;
    if certless { crate::tls::certless(&trust, &options)? }
    let tickets = if certless { crate::tls::ticket_keys(&options.ticket_keys) } else { Ok(()) };
    let mut tls = (!files.is_empty()).then(|| crate::tls::server((&files, passwords.as_ref()), named, &trust, options)).transpose()?;
    if let Some(file) = dhparam.filter(|_| !later) { crate::tls::dhparam(&file)? }
    if let Some(tls) = tls.as_mut().filter(|_| !first) { built.warnings.append(&mut tls.warnings) }
    tickets?;
    Ok(tls)
}

#[derive(Default)]
pub(super) struct Built {
    passwords: HashMap<PathBuf, Arc<Passwords>>,
    cert_caches: super::plain_build::BuiltCertCaches,
    quic_keys: super::quic_build::BuiltKeys,
    limit_zones: crate::limit::Zones,
    session_zones: super::plain_build::BuiltSessionZones,
    logs: Vec<Arc<crate::log::Log>>,
    clients: Vec<ClientSlot>,
    stream_clients: Vec<ClientSlot>,
    servers: Vec<Option<crate::tls::ServerTls>>,
    mail: Vec<(usize, Arc<crate::tls::ServerTls>)>,
    stream: Vec<(usize, Arc<crate::tls::ServerTls>)>,
    warnings: Vec<String>,
    checking: bool,
    many_workers: bool,
}

impl Built {
    pub(super) fn with_cert_caches(cert_caches: super::plain_build::BuiltCertCaches) -> Built {
        Built { cert_caches, ..Built::default() }
    }

    pub(super) fn checking(self) -> Built {
        Built { checking: true, ..self }
    }

    pub(super) fn with_many_workers(self, many_workers: bool) -> Built {
        Built { many_workers, ..self }
    }

    pub(super) fn with_quic_keys(self, quic_keys: super::quic_build::BuiltKeys) -> Built {
        Built { quic_keys, ..self }
    }

    pub(super) fn with_limit_zones(self, limit_zones: crate::limit::Zones) -> Built {
        Built { limit_zones, ..self }
    }

    pub(super) fn limit_zones(&self) -> &crate::limit::Zones {
        &self.limit_zones
    }

    pub(super) fn with_session_zones(self, session_zones: super::plain_build::BuiltSessionZones) -> Built {
        Built { session_zones, ..self }
    }

    fn passwords(&mut self, path: Option<&Path>) -> Result<Option<Arc<Passwords>>, String> {
        let Some(path) = path else { return Ok(None) };
        if let Some(read) = self.passwords.get(path) { return Ok(Some(read.clone())) }
        let read = Arc::new(Passwords::read(path)?);
        self.passwords.insert(path.to_path_buf(), read.clone());
        Ok(Some(read))
    }

    pub(super) fn with_clients(self, clients: Vec<ClientSlot>, stream_clients: Vec<ClientSlot>) -> Built {
        Built { clients, stream_clients, ..self }
    }

    pub(super) fn session_zones(&self) -> &super::plain_build::BuiltSessionZones {
        &self.session_zones
    }

    pub(super) fn with_logs(self, logs: Vec<Arc<crate::log::Log>>) -> Built {
        Built { logs, ..self }
    }

    pub(super) fn logs(&self) -> &[Arc<crate::log::Log>] {
        &self.logs
    }

    pub(super) fn quic_keys(&self) -> &super::quic_build::BuiltKeys {
        &self.quic_keys
    }

    pub(super) fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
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

fn without_unimplemented_options(load: &mut Load) -> Vec<(String, String)> {
    let (commands, used) = match load {
        Load::Server { commands, strict, .. } => (commands, *strict),
        Load::Client { load, .. } => (&mut load.commands, load.used),
        Load::Mail(load) => (&mut load.commands, true),
        Load::Stream(load) => (&mut load.commands, true),
        Load::StreamClient { load, .. } => (&mut load.commands, true),
        _ => return Vec::new(),
    };
    let left = commands.extract_if(.., |(name, value)| crate::tls_names::unimplemented_option("ssl_conf_command", name, value).is_some());
    left.filter(|_| used).collect()
}

fn conf_ca_files(commands: &[(String, String)]) -> Result<(), String> {
    for (kind, path, at) in twinx_engine::tls_files::conf_ca_files(commands, "") {
        if super::journal_build::pipe(&path) { continue }
        let load = twinx_engine::tls_files::Load { prefix: PathBuf::new(), module: "", files: vec![(kind, path.clone(), at)], passwords: None, stapling: None };
        if !load.check(&crate::disk::Disk, &crate::host::Os, &mut Vec::new())?.is_empty() { return Err(format!("\"{}\" in \"ssl_conf_command\" cannot be read", path.display())) }
    }
    Ok(())
}

fn ticket_keys(load: &Load) -> &[PathBuf] {
    match load {
        Load::Server { load, .. } => &load.options.ticket_keys,
        Load::Mail(load) => &load.server.options.ticket_keys,
        Load::Stream(load) => &load.server.options.ticket_keys,
        _ => &[],
    }
}

pub(super) fn run(plain: Load, end: &str, names: &crate::vars::Names, built: &mut Built) -> Result<(), String> {
    let keys = ticket_keys(&plain).to_vec();
    loaded(plain, names, built).map_err(|e| match crate::tls::ticket_keys(&keys) {
        Err(ticket) if ticket == e => format!("{e} in {end}"),
        _ => e,
    })
}

fn loaded(mut plain: Load, names: &crate::vars::Names, built_tls: &mut Built) -> Result<(), String> {
    let left = if built_tls.checking { without_unimplemented_options(&mut plain) } else { Vec::new() };
    loaded_alone(plain, names, built_tls)?;
    conf_ca_files(&left)
}

fn loaded_alone(plain: Load, names: &crate::vars::Names, built_tls: &mut Built) -> Result<(), String> {
    match plain {
        Load::Ciphers { .. } | Load::StreamCiphers { .. } | Load::Refused { .. } | Load::Commands { .. } => plain.check(),
        Load::Client { ref load, .. } if load.analyzing => plain.check(),
        Load::StreamClient { ref load, .. } if load.analyzing => plain.check(),
        Load::Server { load, commands, strict, dhparam, cache } => {
            let built = commanded_server(*load, &commands, strict, dhparam, cache, names, built_tls)?;
            built_tls.servers.push(built);
            Ok(())
        }
        Load::Client { load, id, after } => {
            let built = match after.and_then(|a| built_tls.clients.get(a)).and_then(|a| a.get()) {
                Some(config) => Some(config.clone()),
                None => client(&load, built_tls)?,
            };
            if let Some((slot, config)) = built_tls.clients.get(id).zip(built) { let _ = slot.set(config); }
            Ok(())
        }
        Load::OcspZone { name, size, at } => crate::ocsp::zone(&name, size).map_err(|e| format!("{e} in {at}")),
        Load::Mail(l) => {
            let MailLoad { index, ciphers, commands, dhparam, alpn, server } = *l;
            let ServerLoad { mut files, passwords, trust, options, .. } = server;
            let passwords = built_tls.passwords(passwords.as_deref())?;
            let mut options = built_options(options, &built_tls.session_zones);
            if let Some((list, at)) = ciphers {
                crate::tls_names::server_ciphers(&list, options.protocols).map_err(|e| if e.ends_with("is not implemented by twinx") { format!("{e} in {at}") } else { e })?;
                options.ciphers = Some(list);
            }
            let plain = options.clone();
            let trust: Vec<&Path> = trust.iter().map(PathBuf::as_path).collect();
            let extra = server_conf_commands("ssl_conf_command", &commands, &mut options);
            let later = !extra.as_ref().is_ok_and(|e| e[0].is_empty());
            if later {
                let first: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
                crate::tls::server((&first, passwords.as_ref()), None, &trust, plain)?;
                if let Some(file) = &dhparam { crate::tls::dhparam(file)? }
            }
            let extra = extra?;
            crate::tls::conf_command_files(&extra)?;
            files.extend(extra[0].iter().cloned().zip(extra[1].iter().cloned()));
            let files: Vec<(&Path, &Path)> = files.iter().map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
            let tls = crate::tls::server((&files, passwords.as_ref()), None, &trust, options)?.with_alpn(alpn);
            if let Some(file) = dhparam.filter(|_| !later) { crate::tls::dhparam(&file)? }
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
            if built_tls.stream_clients.get(id).is_some_and(|s| s.get().is_some()) { return Ok(()) }
            let config = configured(&(*load).into(), built_tls)?;
            if let Some(slot) = built_tls.stream_clients.get(id) { let _ = slot.set(config); }
            Ok(())
        }
    }
}
