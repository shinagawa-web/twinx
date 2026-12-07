//! The ssl module: the free functions that read the ssl directives, of servers and of proxied connections.

use super::*;

pub(super) fn verify_client(value: &str) -> Result<u8, String> {
    let i = ["off", "on", "optional", "optional_no_ca"].iter().position(|v| *v == value);
    i.map(|i| i as u8).ok_or_else(|| format!("invalid value \"{value}\" in \"ssl_verify_client\" directive, it must be \"on\", \"off\", \"optional\" or \"optional_no_ca\""))
}

pub(super) fn ssl_to(name: &str) -> Option<(usize, &str)> {
    const NAMES: [&str; 14] = ["session_reuse", "certificate", "certificate_key", "certificate_cache", "password_file", "verify", "trusted_certificate", "crl", "verify_depth", "name", "server_name", "protocols", "ciphers", "conf_command"];
    let (module, rest) = ["proxy_ssl_", "grpc_ssl_", "uwsgi_ssl_"].iter().enumerate().find_map(|(i, p)| name.strip_prefix(p).map(|r| (i, r)))?;
    NAMES.contains(&rest).then_some((module, rest))
}

pub(super) fn cert_cache(name: &str, args: &[String]) -> Result<Option<Arc<crate::tls::CertCache>>, String> {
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
    Ok(Some(Arc::new(crate::tls::CertCache::new(max as usize, valid, inactive))))
}

pub(super) fn protocols(args: &[String]) -> Result<[bool; 2], String> {
    if let Some(a) = args.iter().find(|a| !["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"].iter().any(|p| p.eq_ignore_ascii_case(a))) { return Err(format!("invalid value \"{a}\"")) }
    Ok(["TLSv1.2", "TLSv1.3"].map(|p| args.iter().any(|a| a.eq_ignore_ascii_case(p))))
}

/// ssl_protocols `d` after the directives `before` it at the same level, as
/// ngx_conf_set_bitmask_slot reads it: each one at a level adds its protocols to those of the
/// earlier ones, and a protocol named again only warns (nginx's `duplicate value "V"`, pushed to
/// `warnings`). Whether TLS 1.2 and TLS 1.3 are on.
pub(super) fn protocols_at(before: &[Directive], d: &Directive, warnings: &mut Vec<String>) -> Result<[bool; 2], String> {
    const NAMES: [&str; 6] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    protocols(&d.args)?;
    let mut set = [false; 6];
    for a in before.iter().filter(|b| b.name == d.name).flat_map(|b| &b.args) {
        if let Some(k) = NAMES.iter().position(|p| p.eq_ignore_ascii_case(a)) { set[k] = true }
    }
    for a in &d.args {
        let k = NAMES.iter().position(|p| p.eq_ignore_ascii_case(a)).unwrap_or_default();
        if set[k] { warnings.push(format!("duplicate value \"{a}\" in {}", d.at)) }
        set[k] = true;
    }
    Ok([set[4], set[5]])
}

/// The commands of OpenSSL's SSL_CONF_cmd that nginx can give in a configuration file (nginx sets
/// the file, server, client and certificate flags), by the name OpenSSL takes in any case there.
const SSL_CONF_COMMANDS: &[&str] = &[
    "SignatureAlgorithms", "ClientSignatureAlgorithms", "Curves", "Groups", "ECDHParameters", "CipherString", "Ciphersuites",
    "Protocol", "MinProtocol", "MaxProtocol", "Options", "VerifyMode", "Certificate", "PrivateKey", "ServerInfoFile",
    "ChainCAPath", "ChainCAFile", "ChainCAStore", "VerifyCAPath", "VerifyCAFile", "VerifyCAStore", "RequestCAFile", "ClientCAFile",
    "RequestCAPath", "ClientCAPath", "RequestCAStore", "ClientCAStore", "DHParameters", "RecordPadding", "NumTickets",
];

/// The names "Options" takes in OpenSSL 3.
const SSL_OPTIONS: &[&str] = &[
    "SessionTicket", "EmptyFragments", "Bugs", "Compression", "ServerPreference", "NoResumptionOnRenegotiation", "DHSingle", "ECDHSingle",
    "UnsafeLegacyRenegotiation", "UnsafeLegacyServerConnect", "NoRenegotiation", "AllowNoDHEKEX", "PreferNoDHEKEX", "PrioritizeChaCha",
    "MiddleboxCompat", "AntiReplay", "ExtendedMasterSecret", "CANames", "KTLS", "KTLSTxZerocopySendfile", "IgnoreUnexpectedEOF",
    "EncryptThenMac", "NoTxCertificateCompression", "NoRxCertificateCompression",
];

/// The protocols OpenSSL's "Protocol", "MinProtocol" and "MaxProtocol" name, oldest first.
const SSL_VERSIONS: &[&str] = &["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// Whether the value of this command is a file name, which nginx takes from the prefix.
pub(super) fn conf_command_file(name: &str) -> bool {
    ["Certificate", "PrivateKey"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// The commands carried out in order, as OpenSSL's SSL_CONF_cmd carries them out on nginx's context,
/// over the protocols the directive's "*_protocols" gives. A command OpenSSL does not know, or a
/// value it does not take, fails as in nginx. A command or value OpenSSL takes that twinx does not
/// carry out is refused as not implemented: twinx never drops one.
/// Carried out: Certificate, PrivateKey, CipherString, Ciphersuites, Groups, Curves, Protocol,
/// MinProtocol, MaxProtocol, and Options SessionTicket, ServerPreference, KTLS and -Compression.
pub(super) fn conf_commands(directive: &str, commands: &[(String, String)], protocols: &mut [bool; 2]) -> Result<Commanded, String> {
    let mut done = Commanded::default();
    let (mut mask, mut bounds) = (*protocols, [0, SSL_VERSIONS.len() - 1]);
    for (name, value) in commands {
        let failed = || format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed");
        let refused = |what: String| format!("{what} in \"{directive}\" is not implemented by twinx");
        let Some(command) = SSL_CONF_COMMANDS.iter().copied().find(|c| c.eq_ignore_ascii_case(name)) else { return Err(failed()) };
        // OpenSSL takes the names of a list in any case, each with "-" to clear it or "+" or nothing to set it.
        let list = |names: &[&'static str]| value.split(',').map(str::trim).map(|o| {
            let (on, word) = o.strip_prefix('-').map_or((true, o.strip_prefix('+').unwrap_or(o)), |o| (false, o));
            names.iter().copied().find(|n| n.eq_ignore_ascii_case(word)).map(|n| (on, n)).ok_or_else(failed)
        }).collect::<Result<Vec<_>, _>>();
        match command {
            "Certificate" | "PrivateKey" => done.files[usize::from(command == "PrivateKey")].push(PathBuf::from(value)),
            "Options" => for (on, option) in list(SSL_OPTIONS)? {
                match (option, on) {
                    ("SessionTicket", _) => done.tickets = Some(on),
                    ("ServerPreference", _) => done.prefer = Some(on),
                    // Kernel TLS only moves the work; rustls never compresses, as OpenSSL by default.
                    ("KTLS", _) | ("Compression", false) => {}
                    _ => return Err(refused(format!("\"{command} {}{option}\"", if on { "" } else { "-" }))),
                }
            },
            "Protocol" => for (on, protocol) in list(&["ALL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLSv1", "DTLSv1.2"])? {
                match protocol {
                    "ALL" if !on => mask = [false, false],
                    "TLSv1.2" => mask[0] = on,
                    "TLSv1.3" => mask[1] = on,
                    // Clearing a protocol twinx never does changes nothing; SSLv2 is not in OpenSSL 3.
                    _ if !on || protocol == "SSLv2" => {}
                    _ => return Err(refused(format!("\"{command} {protocol}\""))),
                }
            },
            "MinProtocol" | "MaxProtocol" => {
                let max = command == "MaxProtocol";
                bounds[usize::from(max)] = match SSL_VERSIONS.iter().position(|v| v == value) {
                    Some(i) => i,
                    None if value == "None" => if max { SSL_VERSIONS.len() - 1 } else { 0 },
                    None => return Err(failed()),
                };
            }
            "CipherString" => match crate::tls::ciphers(value) {
                Ok(_) => done.ciphers = Some(value.clone()),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => return Err(failed()),
            },
            "Ciphersuites" => match crate::tls::ciphersuites(value) {
                Ok(suites) => done.tls13 = Some(suites),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => return Err(failed()),
            },
            "Groups" | "Curves" => match crate::tls::curves(value) {
                Ok(_) => done.groups = Some(value.clone()),
                Err(_) => return Err(failed()),
            },
            _ => return Err(refused(format!("\"{command}\""))),
        }
    }
    // An empty "Ciphersuites" leaves TLS 1.3 no suite, so it is not used, as in OpenSSL.
    if done.tls13.as_ref().is_some_and(Vec::is_empty) { (mask[1], done.tls13) = (false, None); }
    let within = |v: &str| SSL_VERSIONS.iter().position(|s| *s == v).is_some_and(|i| bounds[0] <= i && i <= bounds[1]);
    *protocols = [mask[0] && within("TLSv1.2"), mask[1] && within("TLSv1.3")];
    Ok(done)
}

/// "ssl_conf_command" carried out on a server's options; the certificate and key files it names.
pub(super) fn server_conf_commands(directive: &str, commands: &[(String, String)], options: &mut crate::tls::Options) -> Result<[Vec<PathBuf>; 2], String> {
    let done = conf_commands(directive, commands, &mut options.protocols)?;
    if let Some(on) = done.tickets { options.sessions.tickets = on }
    if let Some(on) = done.prefer { options.prefer = on }
    if done.ciphers.is_some() { options.ciphers = done.ciphers }
    if done.groups.is_some() { options.curves = done.groups }
    if done.tls13.is_some() { options.tls13 = done.tls13 }
    Ok(done.files)
}

pub(super) fn ocsp_cache(value: &str) -> Result<Option<String>, String> {
    if value == "off" { return Ok(None) }
    let zone = value.strip_prefix("shared:").and_then(|z| z.rsplit_once(':')).filter(|(name, n)| !name.is_empty() && size(n).is_ok());
    let (name, n) = zone.ok_or_else(|| format!("invalid value \"{value}\""))?;
    crate::ocsp::zone(name, size(n)?)?;
    Ok(Some(name.to_string()))
}

pub(super) fn certified(servers: &[Server], at: &[&str]) -> Result<(), String> {
    let mut noted = std::collections::HashSet::new();
    let has = |s: &Server| !s.level.ssl_certificate.is_empty();
    for addr in servers.iter().flat_map(|s| &s.ssl) {
        let on: Vec<usize> = (0..servers.len()).filter(|&i| servers[i].listen.contains(addr)).collect();
        let default = on.iter().copied().find(|&i| servers[i].defaults.contains(addr)).unwrap_or(on[0]);
        let missing = if has(&servers[default]) { None } else if !servers[default].level.ssl_reject_handshake { Some(default) } else { on.into_iter().find(|&i| !has(&servers[i]) && !servers[i].level.ssl_reject_handshake) };
        let Some(i) = missing else { continue };
        let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
        // Read for checking and explaining, the certificate may be in a file that includes this one.
        if !crate::config::analyzing() { return Err(format!("{what} in {}", at[i])) }
        if noted.insert(i) { crate::config::note(at[i], what.into()) }
    }
    Ok(())
}
