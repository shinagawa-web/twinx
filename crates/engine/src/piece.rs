use crate::template::Escape;

pub const VARIABLES: &[&str] = &["remote_addr", "remote_port", "binary_remote_addr", "server_addr", "server_port", "proxy_protocol_addr", "proxy_protocol_port", "proxy_protocol_server_addr", "proxy_protocol_server_port", "realip_remote_addr", "realip_remote_port", "connection", "nginx_version", "hostname", "pid", "msec", "time_local", "time_iso8601", "bytes_received", "bytes_sent", "session_time", "upstream_addr", "upstream_bytes_sent", "upstream_bytes_received", "upstream_connect_time", "upstream_first_byte_time", "upstream_session_time", "limit_conn_status", "status", "ssl_session_reused", "ssl_session_id", "ssl_cipher", "ssl_server_name", "server_name", "ssl_alpn_protocol", "ssl_protocol", "ssl_client_verify", "ssl_client_cert", "ssl_client_raw_cert", "ssl_client_escaped_cert", "ssl_client_s_dn", "ssl_client_i_dn", "ssl_client_serial", "ssl_client_fingerprint", "ssl_client_v_start", "ssl_client_v_end", "ssl_client_v_remain", "ssl_preread_server_name", "ssl_preread_alpn_protocols", "ssl_preread_protocol", "protocol"];

#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(String),
    Var(String),
}

#[derive(Debug)]
pub struct Format {
    pub line: Vec<Piece>,
    pub escape: Escape,
}

pub fn template_with(value: &str, maps: &[String]) -> Result<Vec<Piece>, String> {
    let (mut pieces, mut rest) = (Vec::new(), value);
    while let Some(i) = rest.find('$') {
        if i > 0 { pieces.push(Piece::Text(rest[..i].into())) }
        let after = &rest[i + 1..];
        let (name, next) = match after.strip_prefix('{') {
            Some(inner) => match inner.find('}') { Some(j) => (&inner[..j], &inner[j + 1..]), None => (inner, "") },
            None => {
                let j = if after.starts_with(|c: char| c.is_ascii_digit()) { 1 } else { after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len()) };
                (&after[..j], &after[j..])
            }
        };
        let lower = name.to_ascii_lowercase();
        let capture = !lower.is_empty() && lower.bytes().all(|c| c.is_ascii_digit());
        if !capture && !VARIABLES.contains(&lower.as_str()) && !crate::vars::GEOIP.iter().any(|v| *v == lower) && !maps.contains(&lower) && !(lower.starts_with("proxy_protocol_tlv_") && crate::nginx_version::since("1.23")) { return Err(lower) }
        pieces.push(Piece::Var(lower));
        rest = next;
    }
    if !rest.is_empty() { pieces.push(Piece::Text(rest.into())) }
    Ok(pieces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_protocol_tlv_is_a_builtin_prefix_from_1_23() {
        for name in ["proxy_protocol_tlv_alpn", "proxy_protocol_tlv_0x01", "proxy_protocol_tlv_ssl_version"] {
            let known = vec![Piece::Var(name.to_string())];
            for version in crate::nginx_version::VERSIONS {
                let read = |maps: &[String]| crate::nginx_version::with(Some(version), || template_with(&format!("${name}"), maps));
                let expected = if version.number() < (1, 23) { Err(name.to_string()) } else { Ok(known.clone()) };
                assert_eq!(read(&[]), expected, "{name} at {}", version.minor);
                assert_eq!(read(&[name.to_string()]), Ok(known.clone()), "{name} at {}", version.minor);
            }
        }
    }
}
