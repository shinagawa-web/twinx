//! The access module: the free functions that read allow, deny and set_real_ip_from.

use super::*;
use super::rewrite::set;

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

impl Builder<'_> {
    pub(super) fn access_directive<'d>(&mut self, _block: &[Directive], _i: usize, d: &'d Directive, _ctx: u16, level: &mut Level, p: &mut Pending<'d>) -> Result<bool, String> {
        let Pending { auth_sets, limits, conns, real_from, access, secure_link, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "secure_link" => { Template::parse(&d.args[0]).map_err(at)?; secure_link[0] = Some(d) }
            "secure_link_md5" => { Template::parse(&d.args[0]).map_err(at)?; secure_link[1] = Some(d) }
            "secure_link_secret" => secure_link[2] = Some(d),
            "auth_basic" => level.auth_basic = Some(Template::parse(&d.args[0]).map_err(at)?),
            "auth_delay" => level.auth_delay = millis(&d.args[0]).map_err(at)?,
            "auth_request" => level.auth_request = Some(d.args[0].clone()).filter(|u| u != "off"),
            "auth_request_set" => auth_sets.get_or_insert_default().push(set(&d.args, &d.at).map_err(at)?),
            "limit_req" => { let l = limits.get_or_insert_default(); l.push(crate::limit::limit(&d.args, l, &self.limit_zones).map_err(at)?) }
            "limit_req_log_level" => level.limit_req_log_level = LEVELS[1..5].iter().position(|l| *l == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? + 1,
            "limit_req_status" => level.limit_req_status = d.args[0].parse().ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
            "limit_req_dry_run" => level.limit_req_dry_run = flag(d).map_err(at)?,
            "limit_conn" => { let l = conns.get_or_insert_default(); l.push(crate::limit::conn_limit(&d.args, l, &self.conn_zones).map_err(at)?) }
            "limit_conn_log_level" => level.limit_conn_log_level = LEVELS[1..5].iter().position(|l| *l == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? + 1,
            "limit_conn_status" => level.limit_conn_status = d.args[0].parse().ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
            "limit_conn_dry_run" => level.limit_conn_dry_run = flag(d).map_err(at)?,
            "allow" | "deny" => {
                access.get_or_insert_default().push((access_net(&d.args[0]).map_err(at)?, d.name == "allow"));
            }
            "satisfy" => level.satisfy_any = ["all", "any"].iter().position(|v| *v == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"satisfy\" directive, it must be \"all\" or \"any\"", d.args[0])))? == 1,
            "set_real_ip_from" => real_from.get_or_insert_default().extend(real_ip_from(&d.args[0]).map_err(at)?),
            "real_ip_header" => level.real_ip_header = d.args[0].clone(),
            "real_ip_recursive" => level.real_ip_recursive = flag(d).map_err(at)?,
            "auth_basic_user_file" => level.auth_basic_user_file = Some((Template::parse(&d.args[0]).map_err(at)?, self.prefix.to_path_buf())),
            _ => return Ok(false),
        }
        Ok(true)
    }
}
