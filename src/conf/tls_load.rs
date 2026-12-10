use std::path::PathBuf;

use crate::tls_names::conf_commands;

pub const BUILTIN: usize = 20480;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Stapling {
    pub verify: bool,
    pub responder: Option<String>,
    pub file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ocsp {
    pub leaf: bool,
    pub responder: Option<String>,
    pub cache: Option<String>,
}

pub(super) enum Load {
    Dhparam(PathBuf),
    Ciphers { list: String, protocols: [bool; 2], at: String },
    Refused { error: String },
    Commands { commands: Vec<(String, String)>, protocols: [bool; 2] },
    Server { load: Box<ServerLoad>, commands: Vec<(String, String)>, strict: bool, dhparam: Option<PathBuf>, cache: Option<usize> },
    Client { load: Box<ClientLoad>, id: usize, after: Option<usize> },
    OcspZone { name: String, size: u64, at: String },
    Mail(Box<MailLoad>),
    StreamCiphers { list: String, protocols: [bool; 2], at: String },
    Stream(Box<StreamLoad>),
    StreamClient { load: Box<StreamClientLoad>, id: usize },
}

impl Load {
    pub(super) fn check(self) -> Result<(), String> {
        match self {
            Load::Ciphers { list, protocols, at } => match crate::tls_names::server_ciphers(&list, protocols) {
                Err(e) if e.ends_with("is not implemented by twinx") => Err(format!("{e} in {at}")),
                checked => checked.map(drop),
            },
            Load::StreamCiphers { list, protocols, at } => crate::tls_names::server_ciphers(&list, protocols).map(drop).map_err(|e| format!("{e} in {at}")),
            Load::Refused { error } => Err(error),
            Load::Commands { commands, mut protocols } => conf_commands("ssl_conf_command", &commands, &mut protocols).map(drop),
            Load::Client { load, .. } => check_client(&load).map(drop),
            Load::StreamClient { load, .. } => check_client(&(*load).into()).map(drop),
            Load::Dhparam(_) | Load::Server { .. } | Load::Mail(_) | Load::Stream(_) | Load::OcspZone { .. } => Ok(()),
        }
    }
}

pub(super) struct StreamLoad {
    pub(super) index: usize,
    pub(super) alpn: Vec<Vec<u8>>,
    pub(super) cache: Option<usize>,
    pub(super) commands: Vec<(String, String)>,
    pub(super) dhparam: Option<PathBuf>,
    pub(super) conflict: Option<(Conflict, String)>,
    pub(super) server: ServerLoad,
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(super) enum Conflict {
    Verify,
    Ocsp,
    Stapling,
}

impl ServerLoad {
    pub(super) fn before(mut self, conflict: Conflict) -> ServerLoad {
        (self.options.stapling, self.options.compress) = (None, false);
        if conflict < Conflict::Stapling { (self.options.curves, self.options.ticket_keys) = (None, Vec::new()) }
        if conflict < Conflict::Ocsp { (self.trust, self.options.verify, self.options.crl) = (Vec::new(), false, None) }
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StreamClientLoad {
    pub(super) commands: Vec<(String, String)>,
    pub(super) protocols: [bool; 2],
    pub(super) fixed: Option<(PathBuf, PathBuf)>,
    pub(super) keyless: Option<String>,
    pub(super) password: Option<PathBuf>,
    pub(super) verify: (bool, Option<PathBuf>, Option<PathBuf>, usize),
    pub(super) ciphers: Option<String>,
    pub(super) reuse: bool,
    pub(super) server_name: bool,
    pub(super) analyzing: bool,
}

impl From<StreamClientLoad> for ClientLoad {
    fn from(load: StreamClientLoad) -> ClientLoad {
        let StreamClientLoad { commands, protocols, fixed, keyless, password, verify, ciphers, reuse, server_name, analyzing } = load;
        ClientLoad { commands, protocols, fixed, keyless, password, verify, ciphers, reuse, server_name, used: true, module: "proxy".into(), analyzing }
    }
}

pub(super) struct MailLoad {
    pub(super) index: usize,
    pub(super) ciphers: Option<(String, String)>,
    pub(super) commands: Vec<(String, String)>,
    pub(super) alpn: &'static [u8],
    pub(super) server: ServerLoad,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ClientLoad {
    pub(super) commands: Vec<(String, String)>,
    pub(super) protocols: [bool; 2],
    pub(super) fixed: Option<(PathBuf, PathBuf)>,
    pub(super) keyless: Option<String>,
    pub(super) password: Option<PathBuf>,
    pub(super) verify: (bool, Option<PathBuf>, Option<PathBuf>, usize),
    pub(super) ciphers: Option<String>,
    pub(super) reuse: bool,
    pub(super) server_name: bool,
    pub(super) used: bool,
    pub(super) module: String,
    pub(super) analyzing: bool,
}

pub(super) fn check_client(load: &ClientLoad) -> Result<bool, String> {
    match planned(load, || Ok(()), || Ok(())) {
        Ok(_) => Ok(true),
        Err(e) if load.used => Err(e),
        Err(_) => Ok(false),
    }
}

pub(super) struct ClientPlan {
    pub(super) protocols: [bool; 2],
    pub(super) suites: Option<Vec<u16>>,
    pub(super) groups: Option<Vec<u16>>,
    pub(super) files: Option<(PathBuf, PathBuf)>,
    pub(super) no_tickets: bool,
    pub(super) ktls: bool,
}

pub(super) fn planned<V>(load: &ClientLoad, certificate: impl FnOnce() -> Result<(), String>, trusted: impl FnOnce() -> Result<V, String>) -> Result<(ClientPlan, V), String> {
    let module = &load.module;
    let replaced = load.commands.iter().any(|c| c.0.eq_ignore_ascii_case("CipherString"));
    let suites = match load.ciphers.as_deref().map(crate::tls_names::ciphers).transpose() {
        Err(e) if replaced && e.ends_with("is not implemented by twinx") => None,
        suites => suites.map_err(|e| e.replace("\"ssl_ciphers\"", &format!("\"{module}_ssl_ciphers\"")))?,
    };
    if let Some(cert) = &load.keyless { return Err(format!("no \"{module}_ssl_certificate_key\" is defined for certificate \"{cert}\"")) }
    certificate()?;
    if load.verify.0 && load.verify.1.is_none() { return Err(format!("no {module}_ssl_trusted_certificate for {module}_ssl_verify")) }
    let trusted = trusted()?;
    let mut protocols = load.protocols;
    let done = conf_commands(&format!("{module}_ssl_conf_command"), &load.commands, &mut protocols)?;
    let files = match (done.files[0].last().cloned(), done.files[1].last().cloned()) {
        (None, None) => load.fixed.clone(),
        (c, k) => load.fixed.clone().map(|(fc, fk)| (c.clone().unwrap_or(fc), k.clone().unwrap_or(fk))).or(c.zip(k)),
    };
    let suites = done.ciphers.as_deref().map(crate::tls_names::ciphers).transpose()?.or(suites);
    let suites = suites.or_else(|| done.tls13.is_some().then(|| crate::tls_names::SUITES.to_vec())).map(|all| crate::tls_names::with_tls13(all, done.tls13.as_deref()));
    let groups = done.groups.as_deref().map(crate::tls_names::curves).transpose()?;
    crate::tls_names::usable(protocols)?;
    Ok((ClientPlan { protocols, suites, groups, files, no_tickets: done.tickets == Some(false), ktls: done.ktls == Some(true) }, trusted))
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionOptions {
    pub tickets: bool,
    pub cache: bool,
    pub builtin: usize,
    pub zone: Option<String>,
    pub timeout: u64,
    pub early_data: bool,
}

impl Default for SessionOptions {
    fn default() -> SessionOptions {
        SessionOptions { tickets: true, cache: false, builtin: BUILTIN, zone: None, timeout: 300, early_data: false }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ServerOptions {
    pub(super) verify: bool,
    pub(super) sessions: SessionOptions,
    pub(super) compress: bool,
    pub(super) ciphers: Option<String>,
    pub(super) protocols: [bool; 2],
    pub(super) prefer: bool,
    pub(super) curves: Option<String>,
    pub(super) crl: Option<PathBuf>,
    pub(super) depth: usize,
    pub(super) ocsp: Option<Ocsp>,
    pub(super) ticket_keys: Vec<PathBuf>,
    pub(super) stapling: Option<Stapling>,
    pub(super) client_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ServerLoad {
    pub(super) files: Vec<(PathBuf, PathBuf)>,
    pub(super) passwords: Option<PathBuf>,
    pub(super) named: Option<PathBuf>,
    pub(super) trust: Vec<PathBuf>,
    pub(super) options: ServerOptions,
}
