#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Protocol { Imap, Pop3, Smtp }

impl Protocol {
    pub fn named(name: &str) -> Option<Protocol> {
        Some(match name { "imap" => Protocol::Imap, "pop3" => Protocol::Pop3, "smtp" => Protocol::Smtp, _ => return None })
    }

    pub fn name(self) -> &'static str {
        match self { Protocol::Imap => "imap", Protocol::Pop3 => "pop3", Protocol::Smtp => "smtp" }
    }

    pub fn by_port(port: u16) -> Option<Protocol> {
        Some(match port { 143 | 993 => Protocol::Imap, 110 | 995 => Protocol::Pop3, 25 | 465 | 587 => Protocol::Smtp, _ => return None })
    }

    fn methods(self) -> &'static [&'static str] {
        match self {
            Protocol::Imap => &["plain", "login", "", "cram-md5", "external"],
            Protocol::Pop3 => &["plain", "", "apop", "cram-md5", "external"],
            Protocol::Smtp => &["plain", "login", "", "cram-md5", "external", "none"],
        }
    }

    pub fn alpn(self) -> &'static [u8] {
        match self { Protocol::Imap => b"imap", Protocol::Pop3 => b"pop3", Protocol::Smtp => b"smtp" }
    }

    pub fn default_auth(self) -> u8 {
        match self { Protocol::Smtp => PLAIN | LOGIN, _ => PLAIN }
    }

    pub fn default_capabilities(self) -> Vec<String> {
        let caps: &[&str] = match self { Protocol::Imap => &["IMAP4", "IMAP4rev1", "UIDPLUS"], Protocol::Pop3 => &["TOP", "USER", "UIDL"], Protocol::Smtp => &[] };
        caps.iter().map(|c| c.to_string()).collect()
    }
}

pub const PLAIN: u8 = 1;
pub const LOGIN: u8 = 2;
pub const APOP: u8 = 4;
pub const CRAM_MD5: u8 = 8;
pub const EXTERNAL: u8 = 16;
pub const NONE: u8 = 32;

pub fn auth_methods(protocol: Protocol, args: &[String]) -> Result<u8, String> {
    let names = protocol.methods();
    let mut bits = 0;
    for a in args {
        let i = names.iter().position(|n| !n.is_empty() && n.eq_ignore_ascii_case(a)).ok_or_else(|| format!("invalid value \"{a}\""))?;
        bits |= 1 << i;
    }
    Ok(bits)
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Starttls { #[default] Off, On, Only }

#[derive(Debug, Clone, PartialEq)]
pub struct AuthHttp {
    pub addr: crate::addr::Socket,
    pub host: String,
    pub uri: String,
}

impl AuthHttp {
    pub fn parse(url: &str) -> Option<(String, String)> {
        let rest = url.strip_prefix("http://").unwrap_or(url);
        if let Some((path, uri)) = crate::addr::unix_url(rest) { return (!path.is_empty()).then(|| (format!("unix:{path}"), uri.filter(|u| !u.is_empty()).unwrap_or_else(|| "/".into()))) }
        let (host, uri) = rest.find('/').map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
        (!host.is_empty()).then(|| (host.to_string(), uri.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_names_the_protocol() {
        assert_eq!([Protocol::Imap, Protocol::Pop3, Protocol::Smtp].map(Protocol::alpn), [&b"imap"[..], b"pop3", b"smtp"]);
    }

    #[test]
    fn auth_methods_are_named_per_protocol() {
        assert_eq!(auth_methods(Protocol::Pop3, &["plain".into(), "APOP".into(), "cram-md5".into()]), Ok(PLAIN | APOP | CRAM_MD5));
        assert_eq!(auth_methods(Protocol::Pop3, &["login".into()]), Err("invalid value \"login\"".into()));
        assert_eq!(auth_methods(Protocol::Smtp, &["none".into()]), Ok(1 << 5));
        assert_eq!(auth_methods(Protocol::Imap, &["none".into()]), Err("invalid value \"none\"".into()));
    }
}
