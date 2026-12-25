use crate::addr::local_addr;
use crate::template::Part;
use crate::upstream::Addr;
use crate::vars::{Names, Template};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassFacts {
    pub scheme: String,
    pub ssl: bool,
    pub host: String,
    pub uri: Option<String>,
    pub variable: bool,
}

#[derive(Debug, Clone)]
pub struct PlainPass {
    pub host: String,
    pub scheme: String,
    pub ssl: bool,
    pub uri: Option<String>,
    pub url: Option<Template>,
    pub grpc: bool,
    pub group: PassGroup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassGroup { Named(String), Implicit(String), Unix(Addr), Variable }

impl PassFacts {
    pub fn of(p: &PlainPass) -> PassFacts {
        PassFacts { scheme: p.scheme.clone(), ssl: p.ssl, host: p.host.clone(), uri: p.uri.clone(), variable: p.url.is_some() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassModule { Proxy, Grpc, Uwsgi, Scgi, Fastcgi, Memcached, Tunnel }

pub fn proxy_bind(names: &Names, args: &[String]) -> Result<Option<(Template, bool)>, String> {
    if args.len() == 1 && args[0] == "off" { return Ok(None); }
    if let Some(a) = args.get(1).filter(|a| *a != "transparent") { return Err(format!("invalid parameter \"{a}\"")); }
    let address = Template::parse_in(names, &args[0])?;
    let literal = address.0.iter().all(|p| matches!(p, Part::Text(_)));
    if literal && local_addr(&args[0]).is_none() { return Err(format!("invalid address \"{}\"", args[0])); }
    Ok(Some((address, args.len() == 2)))
}
