use std::path::PathBuf;

use crate::tls_names::{checked_conf_commands, conf_commands};
pub use crate::tls::{BUILTIN, Ocsp, SessionOptions, Stapling};

pub enum Load {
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
    pub fn check(self) -> Result<(), String> {
        match self {
            Load::Ciphers { list, protocols, at } | Load::StreamCiphers { list, protocols, at } => match crate::tls_names::server_ciphers(&list, protocols) {
                Err(e) if e.ends_with("is not implemented by twinx") => Err(format!("{e} in {at}")),
                checked => checked.map(drop),
            },
            Load::Refused { error } => Err(error),
            Load::Commands { commands, mut protocols } => checked_conf_commands("ssl_conf_command", &commands, &mut protocols).and_then(|c| c.loadable("ssl_conf_command")).map(drop),
            Load::Client { load, .. } => check_client(&load).map(drop),
            Load::StreamClient { load, .. } => check_client(&(*load).into()).map(drop),
            Load::Server { load, .. } => curves(&load),
            Load::Stream(load) => curves(&load.server),
            Load::Mail(load) => {
                if let Some((list, _)) = &load.ciphers { crate::tls_names::server_ciphers(list, load.server.options.protocols).map(drop).or_else(|e| if e.ends_with("is not implemented by twinx") { Ok(()) } else { Err(e) })? }
                curves(&load.server)
            }
            Load::OcspZone { .. } => Ok(()),
        }
    }
}

fn curves(load: &ServerLoad) -> Result<(), String> {
    load.options.curves.as_deref().map_or(Ok(()), crate::tls_names::server_curves)
}

pub struct StreamLoad {
    pub index: usize,
    pub alpn: Vec<Vec<u8>>,
    pub cache: Option<usize>,
    pub commands: Vec<(String, String)>,
    pub dhparam: Option<PathBuf>,
    pub conflict: Option<(Conflict, String)>,
    pub server: ServerLoad,
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub enum Conflict {
    Verify,
    Ocsp,
    Stapling,
}

impl ServerLoad {
    pub fn before(mut self, conflict: Conflict) -> ServerLoad {
        (self.options.stapling, self.options.compress) = (None, false);
        if conflict < Conflict::Stapling { (self.options.curves, self.options.ticket_keys) = (None, Vec::new()) }
        if conflict < Conflict::Ocsp { (self.trust, self.options.verify, self.options.crl) = (Vec::new(), false, None) }
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StreamClientLoad {
    pub commands: Vec<(String, String)>,
    pub protocols: [bool; 2],
    pub fixed: Option<(PathBuf, PathBuf)>,
    pub keyless: Option<String>,
    pub password: Option<PathBuf>,
    pub verify: (bool, Option<PathBuf>, Option<PathBuf>, u64),
    pub ciphers: Option<String>,
    pub reuse: bool,
    pub server_name: bool,
    pub analyzing: bool,
}

impl From<StreamClientLoad> for ClientLoad {
    fn from(load: StreamClientLoad) -> ClientLoad {
        let StreamClientLoad { commands, protocols, fixed, keyless, password, verify, ciphers, reuse, server_name, analyzing } = load;
        ClientLoad { commands, protocols, fixed, keyless, password, verify, ciphers, reuse, server_name, used: true, module: "proxy".into(), analyzing }
    }
}

pub struct MailLoad {
    pub index: usize,
    pub ciphers: Option<(String, String)>,
    pub commands: Vec<(String, String)>,
    pub dhparam: Option<PathBuf>,
    pub alpn: &'static [u8],
    pub end: String,
    pub server: ServerLoad,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClientLoad {
    pub commands: Vec<(String, String)>,
    pub protocols: [bool; 2],
    pub fixed: Option<(PathBuf, PathBuf)>,
    pub keyless: Option<String>,
    pub password: Option<PathBuf>,
    pub verify: (bool, Option<PathBuf>, Option<PathBuf>, u64),
    pub ciphers: Option<String>,
    pub reuse: bool,
    pub server_name: bool,
    pub used: bool,
    pub module: String,
    pub analyzing: bool,
}

pub fn check_client(load: &ClientLoad) -> Result<bool, String> {
    match planned(load, || Ok(()), || Ok(())) {
        Ok(_) => Ok(true),
        Err(e) if load.used => Err(e),
        Err(_) => Ok(false),
    }
}

pub struct ClientPlan {
    pub protocols: [bool; 2],
    pub suites: Option<Vec<u16>>,
    pub groups: Option<Vec<u16>>,
    pub files: Option<(PathBuf, PathBuf)>,
    pub no_tickets: bool,
    pub ktls: bool,
}

pub fn planned<V>(load: &ClientLoad, certificate: impl FnOnce() -> Result<(), String>, trusted: impl FnOnce() -> Result<V, String>) -> Result<(ClientPlan, V), String> {
    let module = &load.module;
    let replaced = load.commands.iter().any(|c| c.0.eq_ignore_ascii_case("CipherString"));
    let mut certificate = Some(certificate);
    let mut certificates = || -> Result<(), String> {
        if let Some(cert) = &load.keyless { return Err(format!("no \"{module}_ssl_certificate_key\" is defined for certificate \"{cert}\"")) }
        certificate.take().map_or(Ok(()), |c| c())
    };
    let early = crate::nginx_version::before("1.21");
    if early { certificates()? }
    let suites = match load.ciphers.as_deref().map(crate::tls_names::ciphers).transpose() {
        Err(e) if replaced && e.ends_with("is not implemented by twinx") => None,
        suites => suites.map_err(|e| e.replace("\"ssl_ciphers\"", &format!("\"{module}_ssl_ciphers\"")))?,
    };
    if !early { certificates()? }
    if load.verify.0 && load.verify.1.is_none() { return Err(format!("no {module}_ssl_trusted_certificate for {module}_ssl_verify")) }
    let trusted = trusted()?;
    let mut protocols = load.protocols;
    let directive = format!("{module}_ssl_conf_command");
    let read = if load.analyzing { checked_conf_commands } else { conf_commands };
    let done = read(&directive, &load.commands, &mut protocols)?.loadable(&directive)?;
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
pub struct ServerOptions {
    pub verify: bool,
    pub sessions: SessionOptions,
    pub compress: bool,
    pub ciphers: Option<String>,
    pub protocols: [bool; 2],
    pub prefer: bool,
    pub curves: Option<String>,
    pub crl: Option<PathBuf>,
    pub depth: u64,
    pub ocsp: Option<Ocsp>,
    pub ticket_keys: Vec<PathBuf>,
    pub stapling: Option<Stapling>,
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerLoad {
    pub files: Vec<(PathBuf, PathBuf)>,
    pub passwords: Option<PathBuf>,
    pub named: Option<PathBuf>,
    pub trust: Vec<PathBuf>,
    pub options: ServerOptions,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{with, NginxVersion};

    #[test]
    fn stream_ssl_ciphers_that_match_nothing_are_refused_without_a_place() {
        let load = Load::StreamCiphers { list: "ECCdraft".into(), protocols: [true, true], at: "nginx.conf:7".into() };
        let got = with(Some(NginxVersion::find("1.30").unwrap()), || load.check());
        assert_eq!(got, Err("SSL_CTX_set_cipher_list(\"ECCdraft\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)".to_string()));
    }

    #[test]
    fn a_missing_key_is_found_before_the_ciphers_until_1_21() {
        let load = ClientLoad { commands: Vec::new(), protocols: [true, true], fixed: None, keyless: Some("c.crt".into()), password: None, verify: (false, None, None, 1), ciphers: Some("ECCdraft".into()), reuse: true, server_name: false, used: true, module: "proxy".into(), analyzing: true };
        let keyless = "no \"proxy_ssl_certificate_key\" is defined for certificate \"c.crt\"";
        for (minor, want) in [
            ("1.18", keyless),
            ("1.20", keyless),
            ("1.21", "SSL_CTX_set_cipher_list(\"ECCdraft\") failed (SSL: error:1410D0B9:SSL routines:SSL_CTX_set_cipher_list:no cipher match)"),
            ("1.31", "SSL_CTX_set_cipher_list(\"ECCdraft\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)"),
        ] {
            let got = with(Some(NginxVersion::find(minor).unwrap()), || check_client(&load));
            assert_eq!(got, Err(want.to_string()), "{minor}");
        }
    }

    #[test]
    fn an_option_twinx_does_not_have_is_refused_only_when_loading() {
        let commands = vec![("Options".to_string(), "PrioritizeChaCha".to_string())];
        assert_eq!(Load::Commands { commands: commands.clone(), protocols: [true, true] }.check(), Ok(()));
        let load = |analyzing| ClientLoad { commands: commands.clone(), protocols: [true, true], fixed: None, keyless: None, password: None, verify: (false, None, None, 1), ciphers: None, reuse: true, server_name: false, used: true, module: "grpc".into(), analyzing };
        assert_eq!(check_client(&load(true)), Ok(true));
        assert_eq!(check_client(&load(false)), Err("\"Options PrioritizeChaCha\" in \"grpc_ssl_conf_command\" is not implemented by twinx".to_string()));
    }
}
