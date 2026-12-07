//! The access module: the free functions that read allow, deny and set_real_ip_from.

use super::*;

/// KTLS changes nothing: twinx keeps TLS in user space.
/// Like nginx, what is not an address or a network is a host name, resolved once when reading:
/// so "1" is 0.0.0.1, as inet_aton() reads it.
pub(super) fn real_ip_from(arg: &str) -> Result<Vec<crate::geo::Net>, String> {
    if arg == "unix:" { return Ok(crate::geo::net(&crate::unix::PEER.ip().to_string()).into_iter().collect()) }
    if let Some(net) = crate::geo::net(arg) { return Ok(vec![net]) }
    let not_found = || format!("host not found in set_real_ip_from \"{arg}\"");
    if arg.contains('/') { return Err(not_found()) }
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(arg, 0)).map_err(|_| not_found())?;
    let nets: Vec<_> = addrs.filter_map(|a| crate::geo::net(&a.ip().to_string())).collect();
    if nets.is_empty() { Err(not_found()) } else { Ok(nets) }
}

/// The client an allow or deny rule takes, in http and in stream: None for "all".
pub(super) fn access_net(arg: &str) -> Result<Option<crate::geo::Net>, String> {
    match arg {
        "all" => Ok(None),
        "unix:" => Ok(Some(crate::geo::unix())),
        _ => crate::geo::net(arg).map(Some).ok_or_else(|| format!("invalid parameter \"{arg}\"")),
    }
}
