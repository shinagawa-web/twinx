use crate::template::lowered;
use crate::{geo, map, split};

#[derive(Default)]
pub struct Names {
    pub geos: geo::Declared,
    pub maps: map::Declared,
    pub splits: split::Names,
    pub defined: Vec<(String, &'static str)>,
    pub captures: Vec<String>,
    pub user: Vec<String>,
    pub unprovided: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    pub files: std::sync::atomic::AtomicBool,
    pub analyzing: bool,
}

impl Names {
    pub fn files_used(&self) -> bool {
        self.files.load(std::sync::atomic::Ordering::Relaxed)
    }
}

pub fn add_captures(names: &mut Names, re: &crate::pattern::Regex) {
    for name in re.names().flatten() { if !names.captures.iter().any(|c| c == name) { names.captures.push(name.to_string()) } }
}

pub fn add_user(user: &mut Vec<String>, name: &str) {
    let name = &*lowered(name);
    if !user.iter().any(|u| u == name) { user.push(name.to_string()) }
}

pub fn add_set(set: &mut Vec<String>, user: &[String], captures: &[String], name: &str) {
    let name = &*lowered(name);
    let declared = user.iter().chain(captures).any(|u| u == name);
    if !declared && !set.iter().any(|n| n == name) { set.push(name.to_string()); }
}

pub fn nginx_has(name: &str, protocol: &str) -> bool {
    crate::nginx_version::variables().iter().filter(|v| v.protocol == protocol)
        .any(|v| if v.prefix { name.starts_with(v.name) } else { v.name == name })
}

pub fn definable(written: &str, protocol: &str) -> Result<(), String> {
    let name = &*lowered(written);
    let changeable = matches!(name, "args" | "limit_rate" | "proxy_host" | "proxy_port" | "invalid_referer" | "modern_browser" | "ancient_browser" | "msie" | "uid_reset") || name.starts_with("ssl_") && !name.starts_with("ssl_preread_");
    let builtin = || crate::nginx_version::variables().iter().any(|v| !v.prefix && v.protocol == protocol && v.name == name && v.module != "geoip");
    if !changeable && builtin() { Err(format!("the duplicate \"{written}\" variable")) } else { Ok(()) }
}

pub fn uncached(name: &str) -> bool {
    matches!(&*lowered(name), "args" | "limit_rate" | "proxy_host" | "proxy_port" | "ssl_early_data")
}

fn unknown(analyzing: bool, names: Option<&Names>, name: &str) -> Result<Var, String> {
    if !analyzing || !nginx_has(name, "http") { return Err(format!("unknown \"{name}\" variable")); }
    if let Some(names) = names {
        let mut unprovided = names.unprovided.lock().unwrap();
        if !unprovided.iter().any(|n| n == name) { unprovided.push(name.to_string()) }
    }
    Ok(Var::Unprovided(name.to_string()))
}

pub fn var_in(names: &Names, name: &str) -> Result<Var, String> {
    if name.is_empty() { return Err("invalid variable name \"$\"".into()); }
    Var::named_in(names, name).map_or_else(|| unknown(names.analyzing, Some(names), name), Ok)
}

pub fn indexed_in(names: &Names, name: &str) -> Result<Var, String> {
    match var_in(names, name)? {
        Var::User(_) if !names.user.iter().any(|u| u == name) => Err(format!("unknown \"{name}\" variable")),
        var => Ok(var),
    }
}

pub fn builtin_in(names: &Names, name: &str) -> bool {
    !matches!(Var::named_in(names, name), None | Some(Var::User(_)))
}

pub fn changeable(names: &Names, name: &str) -> bool {
    Var::named_in(names, name).is_some_and(|v| matches!(v, Var::Args | Var::LimitRate | Var::ProxyHost | Var::ProxyPort | Var::Set(..)) || kept(&v))
}

fn kept(var: &Var) -> bool {
    matches!(var, Var::Geo(_) | Var::Geoip(_) | Var::Map(_) | Var::Split(_) | Var::SslProtocol | Var::SslServerName | Var::SslSessionReused | Var::SslClientVerify | Var::SslClientSDn
        | Var::SslSessionId | Var::SslCipher | Var::SslCiphers | Var::SslCurve | Var::SslCurves | Var::SslSigalg | Var::SslClientSigalg
        | Var::SslAlpnProtocol | Var::SslNone | Var::SslEarlyData | Var::SslClient(_)
        | Var::InvalidReferer | Var::Browser(_) | Var::Msie)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stat { Accepted, Handled, Requests, Active, Reading, Writing, Waiting }

pub const GEOIP: [&str; 16] = [
    "geoip_country_code", "geoip_country_code3", "geoip_country_name", "geoip_org",
    "geoip_city_continent_code", "geoip_city_country_code", "geoip_city_country_code3", "geoip_city_country_name",
    "geoip_region", "geoip_region_name", "geoip_city", "geoip_postal_code",
    "geoip_latitude", "geoip_longitude", "geoip_dma_code", "geoip_area_code",
];

#[derive(Debug, Clone, PartialEq)]
pub enum Var {
    Uri,
    RequestMethod,
    Status,
    RequestLength,
    RequestTime,
    BytesSent,
    BodyBytesSent,
    Pipe,
    Msec,
    TimeIso8601,
    TimeLocal,
    Date(bool),
    RemoteAddr,
    RemotePort,
    BinaryRemoteAddr,
    ServerAddr,
    ServerPort,
    RemoteUser,
    Request,
    Host,
    RequestUri,
    Args,
    RequestBody,
    RequestBodyFile,
    ContentLength,
    Connection,
    ConnectionRequests,
    ConnectionTime,
    RequestPort,
    IsRequestPort,
    UpstreamAddr,
    UpstreamStatus,
    UpstreamCacheStatus,
    UpstreamTime(usize),
    UpstreamBytes(usize),
    ProxyHost,
    ProxyPort,
    ProxyAddXForwardedFor,
    Pid,
    ServerName,
    Scheme,
    Https,
    Http2,
    Http3,
    ServerProtocol,
    SslProtocol,
    SslServerName,
    SslSessionReused,
    SslClientVerify,
    SslClientSDn,
    SslSessionId,
    SslCipher,
    SslCiphers,
    SslCurve,
    SslSigalg,
    SslClientSigalg,
    SslCurves,
    SslAlpnProtocol,
    DocumentRoot,
    InvalidReferer,
    Browser(bool),
    Msie,
    SecureLink,
    SecureLinkExpires,
    UidGot,
    UidSet,
    UidReset,
    SliceRange,
    FastcgiScriptName,
    FastcgiPathInfo,
    RealpathRoot,
    RequestFilename,
    RequestId,
    IsArgs,
    NginxVersion,
    Hostname,
    TcpInfo(u8),
    RequestCompletion,
    ProxyProtocolTlv(String),
    SslNone,
    SslEarlyData,
    SslClient(&'static str),
    LimitRate,
    Capture(String),
    User(String),
    Arg(String),
    Http(String),
    Cookie(String),
    SentHttp(String),
    SentTrailer(String),
    UpstreamHttp(String),
    UpstreamCookie(String),
    UpstreamTrailer(String),
    GzipRatio,
    LimitReq,
    LimitConn,
    Stat(Stat),
    ProxyProtocol(bool, bool),
    RealipRemote(bool),
    Geo(std::sync::Arc<geo::Geo>),
    Geoip(&'static str),
    Map(map::Slot),
    Split(split::Slot),
    Set(String, Box<Var>),
    Unprovided(String),
}

impl Var {
    pub fn named(name: &str) -> Option<Var> {
        Var::lookup(None, name)
    }

    pub fn named_in(names: &Names, name: &str) -> Option<Var> {
        Var::lookup(Some(names), name)
    }

    fn lookup(names: Option<&Names>, name: &str) -> Option<Var> {
        let known = [
            ("uri", Var::Uri), ("status", Var::Status), ("request_length", Var::RequestLength),
            ("request_time", Var::RequestTime), ("bytes_sent", Var::BytesSent),
            ("body_bytes_sent", Var::BodyBytesSent), ("pipe", Var::Pipe), ("msec", Var::Msec),
            ("time_iso8601", Var::TimeIso8601), ("time_local", Var::TimeLocal), ("date_gmt", Var::Date(true)), ("date_local", Var::Date(false)),
            ("remote_addr", Var::RemoteAddr), ("remote_port", Var::RemotePort), ("binary_remote_addr", Var::BinaryRemoteAddr),
            ("server_addr", Var::ServerAddr), ("server_port", Var::ServerPort), ("remote_user", Var::RemoteUser), ("request", Var::Request), ("host", Var::Host),
            ("request_uri", Var::RequestUri), ("args", Var::Args), ("request_body", Var::RequestBody), ("request_body_file", Var::RequestBodyFile),
            ("connection", Var::Connection), ("connection_requests", Var::ConnectionRequests), ("connection_time", Var::ConnectionTime),
            ("request_port", Var::RequestPort), ("is_request_port", Var::IsRequestPort), ("upstream_addr", Var::UpstreamAddr), ("upstream_status", Var::UpstreamStatus), ("upstream_cache_status", Var::UpstreamCacheStatus), ("pid", Var::Pid),
            ("upstream_connect_time", Var::UpstreamTime(0)), ("upstream_header_time", Var::UpstreamTime(1)), ("upstream_response_time", Var::UpstreamTime(2)),
            ("upstream_response_length", Var::UpstreamBytes(0)), ("upstream_bytes_received", Var::UpstreamBytes(1)), ("upstream_bytes_sent", Var::UpstreamBytes(2)),
            ("proxy_host", Var::ProxyHost), ("proxy_port", Var::ProxyPort), ("proxy_add_x_forwarded_for", Var::ProxyAddXForwardedFor),
            ("server_name", Var::ServerName), ("scheme", Var::Scheme), ("https", Var::Https), ("http2", Var::Http2), ("http3", Var::Http3), ("server_protocol", Var::ServerProtocol), ("request_method", Var::RequestMethod), ("limit_rate", Var::LimitRate),
            ("ssl_protocol", Var::SslProtocol), ("ssl_server_name", Var::SslServerName), ("ssl_session_reused", Var::SslSessionReused),
            ("ssl_client_verify", Var::SslClientVerify), ("ssl_client_s_dn", Var::SslClientSDn),
            ("ssl_session_id", Var::SslSessionId), ("ssl_cipher", Var::SslCipher), ("ssl_ciphers", Var::SslCiphers),
            ("ssl_curve", Var::SslCurve), ("ssl_curves", Var::SslCurves), ("ssl_sigalg", Var::SslSigalg), ("ssl_client_sigalg", Var::SslClientSigalg),
            ("ssl_alpn_protocol", Var::SslAlpnProtocol), ("ssl_early_data", Var::SslEarlyData), ("ssl_ech_status", Var::SslNone), ("ssl_ech_outer_server_name", Var::SslNone),
            ("ssl_client_serial", Var::SslClient("serial")), ("ssl_client_fingerprint", Var::SslClient("fingerprint")),
            ("ssl_client_i_dn", Var::SslClient("i_dn")), ("ssl_client_s_dn_legacy", Var::SslClient("s_dn_legacy")), ("ssl_client_i_dn_legacy", Var::SslClient("i_dn_legacy")),
            ("ssl_client_v_start", Var::SslClient("v_start")), ("ssl_client_v_end", Var::SslClient("v_end")), ("ssl_client_v_remain", Var::SslClient("v_remain")),
            ("ssl_client_raw_cert", Var::SslClient("raw_cert")), ("ssl_client_cert", Var::SslClient("cert")), ("ssl_client_escaped_cert", Var::SslClient("escaped_cert")),
            ("document_uri", Var::Uri), ("query_string", Var::Args), ("is_args", Var::IsArgs),
            ("document_root", Var::DocumentRoot), ("fastcgi_script_name", Var::FastcgiScriptName), ("fastcgi_path_info", Var::FastcgiPathInfo), ("realpath_root", Var::RealpathRoot), ("request_filename", Var::RequestFilename),
            ("request_id", Var::RequestId), ("invalid_referer", Var::InvalidReferer), ("modern_browser", Var::Browser(true)), ("ancient_browser", Var::Browser(false)), ("msie", Var::Msie), ("secure_link", Var::SecureLink), ("secure_link_expires", Var::SecureLinkExpires), ("uid_got", Var::UidGot), ("uid_set", Var::UidSet), ("slice_range", Var::SliceRange), ("nginx_version", Var::NginxVersion), ("hostname", Var::Hostname), ("request_completion", Var::RequestCompletion), ("gzip_ratio", Var::GzipRatio), ("limit_req_status", Var::LimitReq), ("limit_conn_status", Var::LimitConn),
            ("connections_active", Var::Stat(Stat::Active)), ("connections_reading", Var::Stat(Stat::Reading)),
            ("connections_writing", Var::Stat(Stat::Writing)), ("connections_waiting", Var::Stat(Stat::Waiting)),
            ("tcpinfo_rtt", Var::TcpInfo(0)), ("tcpinfo_rttvar", Var::TcpInfo(1)), ("tcpinfo_snd_cwnd", Var::TcpInfo(2)), ("tcpinfo_rcv_space", Var::TcpInfo(3)),
            ("proxy_protocol_addr", Var::ProxyProtocol(false, false)), ("proxy_protocol_port", Var::ProxyProtocol(false, true)), ("proxy_protocol_server_addr", Var::ProxyProtocol(true, false)),
            ("proxy_protocol_server_port", Var::ProxyProtocol(true, true)), ("realip_remote_addr", Var::RealipRemote(false)), ("realip_remote_port", Var::RealipRemote(true)),
            ("content_length", Var::ContentLength), ("content_type", Var::Http("content-type".into())),
        ];
        let prefixed: [(&str, fn(String) -> Var, bool); 9] = [
            ("http_", Var::Http, true), ("sent_http_", Var::SentHttp, true), ("sent_trailer_", Var::SentTrailer, true),
            ("upstream_http_", Var::UpstreamHttp, true), ("arg_", Var::Arg, false), ("cookie_", Var::Cookie, false),
            ("upstream_cookie_", Var::UpstreamCookie, false), ("upstream_trailer_", Var::UpstreamTrailer, true), ("proxy_protocol_tlv_", Var::ProxyProtocolTlv, false),
        ];
        let found = prefixed.into_iter().filter(|(p, ..)| *p != "proxy_protocol_tlv_" || crate::nginx_version::since("1.23")).find_map(|(p, var, dashes)| name.strip_prefix(p).map(|n| var(if dashes { n.replace('_', "-") } else { n.to_string() })));
        let is_prefixed = found.is_some();
        let capture = || names.is_some_and(|n| n.captures.iter().any(|c| c == name)).then(|| Var::Capture(name.to_string()));
        let declared = || names.is_some_and(|n| n.user.iter().any(|u| u == name));
        let user = || (name.bytes().all(|c| c.is_ascii_digit()) || declared()).then(|| Var::User(name.to_string()));
        let last = names.and_then(|n| n.defined.iter().rfind(|d| d.0 == name)).map(|d| d.1);
        let defines = |kind: &str| last.is_none_or(|l| l == kind);
        let own = || names.filter(|n| n.defined.iter().any(|d| d.0 == name)).and_then(|n| {
            geo::find_in(&n.geos, name).filter(|_| defines("geo")).map(Var::Geo)
                .or_else(|| map::find_in(&n.maps, name).filter(|_| defines("map")).map(Var::Map))
                .or_else(|| split::find_in(&n.splits, name).filter(|_| defines("split_clients")).map(Var::Split))
        });
        let builtin = || {
            let since = match name { "http3" => "1.25", "request_port" | "is_request_port" => "1.29", "connection_time" => "1.19", _ => "1.18" };
            let var = known.into_iter().find(|(n, _)| *n == name && crate::nginx_version::since(since)).map(|(_, v)| v)?;
            if kept(&var) || matches!(var, Var::Args | Var::LimitRate | Var::ProxyHost | Var::ProxyPort) && name != "query_string" { own().or(Some(var)) } else { Some(var) }
        };
        let var = found.map(|v| own().unwrap_or(v)).or_else(builtin).or_else(|| GEOIP.into_iter().find(|v| *v == name).map(Var::Geoip)).or_else(|| names.filter(|_| defines("geo")).and_then(|n| geo::find_in(&n.geos, name)).map(Var::Geo))
            .or_else(|| names.filter(|_| defines("map")).and_then(|n| map::find_in(&n.maps, name)).map(Var::Map))
            .or_else(|| names.filter(|_| defines("split_clients")).and_then(|n| split::find_in(&n.splits, name)).map(Var::Split)).or_else(capture).or_else(user).or_else(|| (name == "uid_reset").then_some(Var::UidReset));
        let var = var.map(|v| if (kept(&v) || is_prefixed) && !matches!(name, "args" | "limit_rate") && declared() { Var::Set(name.to_string(), Box::new(v)) } else { v });
        if matches!(var, Some(Var::DocumentRoot | Var::RealpathRoot | Var::RequestFilename | Var::FastcgiScriptName | Var::FastcgiPathInfo)) && let Some(names) = names { names.files.store(true, std::sync::atomic::Ordering::Relaxed); }
        var
    }
}

pub type Part = crate::template::Part<Var>;

pub type Template = crate::template::Template<Var>;

impl Template {
    pub fn parse(s: &str) -> Result<Template, String> {
        Template::parse_with(s, |name| Var::named(name).map_or_else(|| unknown(false, None, name), Ok))
    }

    pub fn parse_named(names: &Names, s: &str) -> Result<Template, String> {
        Template::parse_with(s, |name| Var::named_in(names, name).map_or_else(|| unknown(names.analyzing, None, name), Ok))
    }

    pub fn parse_in(names: &Names, s: &str) -> Result<Template, String> {
        Template::parse_with(s, |name| Var::named_in(names, name).map_or_else(|| unknown(names.analyzing, Some(names), name), Ok))
    }
}

pub fn credentials(auth: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let credentials = auth.get(..6).filter(|s| s.eq_ignore_ascii_case("basic ")).and(auth.get(6..))?.trim_start_matches(' ');
    let mut decoded = decode_base64(credentials).filter(|_| !credentials.is_empty())?;
    let colon = decoded.iter().position(|&c| c == b':').filter(|&i| i > 0)?;
    let password = decoded.split_off(colon + 1);
    decoded.pop();
    Some((decoded, password))
}

pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digits: Option<Vec<u32>> = s.bytes().take_while(|&c| c != b'=').map(|c| ALPHABET.iter().position(|&a| a == c).map(|p| p as u32)).collect();
    let digits = digits.filter(|d| d.len() % 4 != 1)?;
    let mut out = Vec::new();
    for group in digits.chunks(4) {
        let n = group.iter().enumerate().fold(0u32, |n, (i, d)| n | d << (18 - 6 * i));
        out.extend_from_slice(&n.to_be_bytes()[1..group.len()]);
    }
    Some(out)
}

pub fn bytes(s: &str) -> Vec<u8> {
    if plain(s.as_bytes()) { return s.as_bytes().to_vec() }
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match c as u32 { n @ 0x10FF00.. => out.push(n as u8), _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()) }
    }
    out
}

pub fn raw(s: &str) -> std::borrow::Cow<'_, [u8]> {
    if plain(s.as_bytes()) { s.as_bytes().into() } else { bytes(s).into() }
}

pub fn push_text(out: &mut String, b: Vec<u8>) {
    match String::from_utf8(b) {
        Ok(s) if odd(s.as_bytes()) => out.push_str(&text(s.as_bytes())),
        Ok(s) if out.is_empty() => *out = s,
        Ok(s) => out.push_str(&s),
        Err(e) => out.push_str(&text(e.as_bytes())),
    }
}

pub fn text(b: &[u8]) -> String {
    as_text(b).into_owned()
}

pub fn as_text(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) if !odd(b) => s.into(),
        _ => escaped(b).into(),
    }
}

#[cold]
fn escaped(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let kept = |out: &mut String, bytes: &[u8]| out.extend(bytes.iter().filter_map(|&c| char::from_u32(0x10FF00 + c as u32)));
    for chunk in b.utf8_chunks() {
        for piece in chunk.valid().split_inclusive(|c| c >= '\u{10FF00}') {
            let own = piece.char_indices().next_back().filter(|c| c.1 >= '\u{10FF00}').map_or(piece.len(), |c| c.0);
            out.push_str(&piece[..own]);
            kept(&mut out, &piece.as_bytes()[own..]);
        }
        kept(&mut out, chunk.invalid());
    }
    out
}

pub fn odd(utf8: &[u8]) -> bool {
    !utf8.is_ascii() && !plain(utf8) && utf8.windows(3).any(|w| w[0] == 0xf4 && w[1] == 0x8f && w[2] >= 0xbc)
}

pub fn plain(utf8: &[u8]) -> bool {
    !utf8.contains(&0xf4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_is_kept_as_text() {
        let kept = |b: &[u8]| {
            let t = text(b);
            assert_eq!((bytes(&t), &*raw(&t), &*as_text(b)), (b.to_vec(), b, &*t), "{b:x?}");
            let mut pushed = String::new();
            for part in [b, b] { push_text(&mut pushed, part.to_vec()) }
            assert_eq!(bytes(&pushed), [b, b].concat(), "{b:x?}");
            assert!(t.chars().filter(|c| *c >= '\u{10FF00}').all(|c| b.contains(&(c as u32 as u8))), "{b:x?}");
        };
        for n in 0x10FEFE..=0x10FFFF {
            let c = char::from_u32(n).unwrap().to_string();
            let c = c.as_bytes();
            assert_eq!(odd(c), n >= 0x10FF00, "{n:x}");
            for b in [c.to_vec(), [b"/a", c, b"b"].concat(), [c, c].concat(), [b"\xff", c, b"\xf4\x8f"].concat(), [&c[1..], c, &c[..3]].concat(), ["\u{e9}\u{10FEFF}".as_bytes(), c, "\u{1f600}".as_bytes()].concat()] { kept(&b) }
        }
        for b in [&b""[..], b"/a?b=c", "\u{e9}\u{1f600}\u{100000}".as_bytes(), b"\xf4", b"\xf4\x8f\xbc", b"\xf4\x90\x80\x80\x00", b"\xc3(\xf0\x9f"] { kept(b) }
        for a in 0..=255 { for b in 0..=255 { kept(&[a, b]) } }
        assert!(matches!(as_text(b"/a?b=c"), std::borrow::Cow::Borrowed(_)));
        assert_eq!(text("\u{10FF2E}".as_bytes()), "\u{10FFF4}\u{10FF8F}\u{10FFBC}\u{10FFAE}");
    }

    #[test]
    fn the_last_of_geo_map_and_split_clients_defines_a_name() {
        let mut names = Names::default();
        names.maps.push(("x".into(), std::sync::Arc::new(std::sync::OnceLock::new())));
        assert!(matches!(Var::named_in(&names, "x"), Some(Var::Map(_))));
        names.defined = vec![("x".into(), "map"), ("x".into(), "split_clients")];
        assert!(!matches!(Var::named_in(&names, "x"), Some(Var::Map(_))));
        names.defined.push(("x".into(), "map"));
        assert!(matches!(Var::named_in(&names, "x"), Some(Var::Map(_))));
    }

    #[test]
    fn a_map_of_a_prefixed_or_changeable_name_replaces_the_builtin_variable() {
        let names = ["args", "limit_rate", "proxy_host", "proxy_port", "http_x", "arg_z", "cookie_c", "sent_http_s", "sent_trailer_s", "upstream_http_u", "upstream_cookie_u", "upstream_trailer_u"];
        for name in names {
            let mut mapped = Names::default();
            mapped.maps.push((name.into(), std::sync::Arc::new(std::sync::OnceLock::new())));
            assert!(!matches!(Var::named_in(&mapped, name), Some(Var::Map(_))), "{name}");
            mapped.defined.push((name.into(), "map"));
            assert!(matches!(Var::named_in(&mapped, name), Some(Var::Map(_))), "{name}");
            add_user(&mut mapped.user, name);
            match Var::named_in(&mapped, name) {
                Some(Var::Map(_)) => assert!(matches!(name, "args" | "limit_rate"), "{name}"),
                Some(Var::Set(_, var)) => assert!(matches!(*var, Var::Map(_)), "{name}"),
                other => panic!("{name} {other:?}"),
            }
            assert_eq!((Var::named_in(&mapped, "query_string"), Var::named_in(&mapped, "http_other")), (Some(Var::Args), Some(Var::Http("other".into()))));
        }
    }

    #[test]
    fn a_map_of_an_uncached_builtin_variable_is_volatile() {
        for (name, volatile) in [("$args", true), ("$Limit_Rate", true), ("$proxy_host", true), ("$http_x", false), ("$own", false)] {
            let block = crate::config::parse(&format!("map $uri {name} {{ default a; }} split_clients $uri {name} {{ * a; }}"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
            let mut names = Names::default();
            map::declare(&mut names, &block).unwrap();
            let splits = split::declare(&mut names, &block).unwrap();
            split::define(&names, splits).unwrap();
            assert_eq!((names.maps[0].1.get().unwrap().volatile, names.splits[0].1.get().unwrap().volatile), (volatile, volatile), "{name}");
        }
    }

    #[test]
    fn proxy_protocol_tlv_is_a_builtin_prefix_from_1_23() {
        for name in ["proxy_protocol_tlv_alpn", "proxy_protocol_tlv_0x01", "proxy_protocol_tlv_ssl_version"] {
            let mut names = Names::default();
            names.maps.push((name.into(), std::sync::Arc::new(std::sync::OnceLock::new())));
            for version in crate::nginx_version::VERSIONS {
                let (plain, mapped, parsed) = crate::nginx_version::with(Some(version), || (Var::named(name), Var::named_in(&names, name), Template::parse(&format!("${name}")).err()));
                if version.number() < (1, 23) {
                    assert_eq!(plain, None, "{name} at {}", version.minor);
                    assert!(matches!(mapped, Some(Var::Map(_))), "{name} at {}", version.minor);
                    assert!(parsed.is_some_and(|e| e.contains(&format!("unknown \"{name}\" variable"))), "{name} at {}", version.minor);
                } else {
                    assert!(matches!(plain, Some(Var::ProxyProtocolTlv(_))), "{name} at {}", version.minor);
                    assert_eq!(parsed, None, "{name} at {}", version.minor);
                }
            }
        }
    }

    #[test]
    fn http3_is_a_builtin_variable_from_1_25() {
        let mut names = Names::default();
        names.maps.push(("http3".into(), std::sync::Arc::new(std::sync::OnceLock::new())));
        let at = |minor: &str, read: &dyn Fn() -> Option<Var>| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), read);
        for minor in ["1.18", "1.24"] {
            assert_eq!(at(minor, &|| Var::named("http3")), None, "{minor}");
            assert!(matches!(at(minor, &|| Var::named_in(&names, "http3")), Some(Var::Map(_))), "{minor}");
        }
        for minor in ["1.25", "1.31"] { assert_eq!(at(minor, &|| Var::named("http3")), Some(Var::Http3), "{minor}") }
    }
}
