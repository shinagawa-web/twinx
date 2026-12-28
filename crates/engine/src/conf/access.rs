use super::*;

pub const ACCESS_DIRECTIVES: &[Spec] = &[
    ("set_real_ip_from", SSM, 1, 1, false),
    ("allow", SSM, 1, 1, false),
    ("deny", SSM, 1, 1, false),
    ("limit_conn", SSM, 2, 2, false),
    ("limit_conn_dry_run", SSM, 1, 1, false),
    ("limit_conn_log_level", SSM, 1, 1, false),
    ("set_real_ip_from", MSM, 1, 1, false),
    ("auth_basic", HSL | LMT, 1, 1, false),
    ("allow", HSL | LMT, 1, 1, false),
    ("deny", HSL | LMT, 1, 1, false),
    ("satisfy", HSL, 1, 1, false),
    ("secure_link", HSL, 1, 1, false),
    ("secure_link_md5", HSL, 1, 1, false),
    ("secure_link_secret", HSL, 1, 1, false),
    ("limit_req", HSL, 1, 3, false),
    ("limit_req_log_level", HSL, 1, 1, false),
    ("limit_req_status", HSL, 1, 1, false),
    ("limit_req_dry_run", HSL, 1, 1, false),
    ("limit_conn", HSL, 2, 2, false),
    ("limit_conn_log_level", HSL, 1, 1, false),
    ("limit_conn_status", HSL, 1, 1, false),
    ("limit_conn_dry_run", HSL, 1, 1, false),
    ("set_real_ip_from", HSL, 1, 1, false),
    ("real_ip_header", HSL, 1, 1, false),
    ("real_ip_recursive", HSL, 1, 1, false),
    ("auth_basic_user_file", HSL | LMT, 1, 1, false),
    ("auth_delay", HSL, 1, 1, false),
    ("auth_request", HSL, 1, 1, false),
    ("auth_request_set", HSL, 2, 2, false),
];

use super::rewrite::set;

pub fn real_ip_from(host: &dyn Host, arg: &str) -> Result<Vec<crate::geo::Net>, String> {
    if arg == "unix:" { return Ok(vec![crate::geo::unix()]) }
    if let Some(net) = crate::geo::net(arg) { return Ok(vec![net]) }
    let not_found = || format!("host not found in set_real_ip_from \"{arg}\"");
    if arg.contains('/') { return Err(not_found()) }
    if let Ok(ip) = arg.parse::<core::net::IpAddr>() { return Ok(vec![crate::geo::host_net(ip)]) }
    let addrs = host.resolve(arg, 0).map_err(|_| not_found())?;
    let nets: Vec<_> = addrs.into_iter().map(|a| crate::geo::host_net(a.ip())).collect();
    if nets.is_empty() { Err(not_found()) } else { Ok(nets) }
}

pub fn access_net(arg: &str) -> Result<Option<crate::geo::Net>, String> {
    match arg {
        "all" => Ok(None),
        "unix:" => Ok(Some(crate::geo::unix())),
        _ => crate::geo::net(arg).map(Some).ok_or_else(|| format!("invalid parameter \"{arg}\"")),
    }
}

impl Builder<'_> {
    pub fn real_ip_from(&mut self, d: &Directive) -> Result<Vec<crate::geo::Net>, String> {
        let arg = &d.args[0];
        if self.analysis && crate::geo::net(arg).is_none() && crate::addr::stand_in(self.host, arg).is_some() {
            self.note(&d.at, unchecked_host(arg, &d.name));
            return Ok(Vec::new())
        }
        let nets = real_ip_from(self.host, arg).map_err(|e| crate::units::at(d, e))?;
        self.obsolete.extend(crate::geo::low_bits(arg, &d.at));
        Ok(nets)
    }

    pub fn plain_limit_req(args: &[Vec<String>]) -> Result<Vec<crate::limit::ReqPlain>, String> {
        args.iter().try_fold(Vec::new(), |mut limits, a| {
            let limit = crate::limit::req_plain(a, &limits)?;
            limits.push(limit);
            Ok(limits)
        })
    }

    pub fn plain_limit_conn(args: &[Vec<String>]) -> Result<Vec<crate::limit::ConnPlain>, String> {
        args.iter().try_fold(Vec::new(), |mut limits, a| {
            let limit = crate::limit::conn_plain(a, &limits)?;
            limits.push(limit);
            Ok(limits)
        })
    }

    pub fn access_directive<'d>(&mut self, _block: &[Directive], _i: usize, d: &'d Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending<'d>) -> Result<bool, String> {
        let Pending { auth_sets, limit_args, conn_args, real_from, access, secure_link, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "secure_link" => { self.template(&d.args[0]).map_err(at)?; secure_link[0] = Some(d) }
            "secure_link_md5" => { self.template(&d.args[0]).map_err(at)?; secure_link[1] = Some(d) }
            "secure_link_secret" => secure_link[2] = Some(d),
            "auth_basic" => (level.auth_basic, level.auth_basic_at) = (Some(self.template(&d.args[0]).map_err(at)?), d.at.clone()),
            "auth_delay" => level.auth_delay = millis(&d.args[0]).map_err(at)?,
            "auth_request" => (level.auth_request, level.auth_request_at) = (Some(d.args[0].clone()).filter(|u| u != "off"), d.at.clone()),
            "auth_request_set" => auth_sets.get_or_insert_default().push(set(self, &d.args, &d.at).map_err(at)?),
            "limit_req" => {
                limit_args.push(d.args.clone());
                let checked = Self::plain_limit_req(limit_args).map_err(at)?;
                if let Some(l) = checked.last().filter(|l| !self.limit_zones.iter().any(|z| z.name == l.zone)) { self.zero_zone(&l.zone) }
                self.limits.0.insert(std::ptr::from_ref(d) as usize, checked);
                level.limit_req_id = Some(std::ptr::from_ref(d) as usize);
            }
            "limit_req_log_level" => level.limit_req_log_level = crate::units::word(&d.args[0], &[("info", 1), ("notice", 2), ("warn", 3), ("error", 4)]).map_err(at)?,
            "limit_req_status" => level.limit_req_status = u16::try_from(crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?).ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
            "limit_req_dry_run" => level.limit_req_dry_run = flag(d).map_err(at)?,
            "limit_conn" => {
                conn_args.push(d.args.clone());
                let checked = Self::plain_limit_conn(conn_args).map_err(at)?;
                if let Some(l) = checked.last().filter(|l| !self.conn_zones.iter().any(|z| z.name == l.zone)) { self.zero_zone(&l.zone) }
                self.limits.1.insert(std::ptr::from_ref(d) as usize, checked);
                level.limit_conn_id = Some(std::ptr::from_ref(d) as usize);
            }
            "limit_conn_log_level" => level.limit_conn_log_level = crate::units::word(&d.args[0], &[("info", 1), ("notice", 2), ("warn", 3), ("error", 4)]).map_err(at)?,
            "limit_conn_status" => level.limit_conn_status = u16::try_from(crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?).ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
            "limit_conn_dry_run" => level.limit_conn_dry_run = flag(d).map_err(at)?,
            "allow" | "deny" => {
                access.get_or_insert_default().push((access_net(&d.args[0]).map_err(at)?, d.name == "allow"));
                self.obsolete.extend(crate::geo::low_bits(&d.args[0], &d.at));
            }
            "satisfy" => level.satisfy_any = crate::units::word(&d.args[0], &[("all", false), ("any", true)]).map_err(at)?,
            "set_real_ip_from" => real_from.get_or_insert_default().extend(self.real_ip_from(d)?),
            "real_ip_header" => level.real_ip_header = d.args[0].clone(),
            "real_ip_recursive" => level.real_ip_recursive = flag(d).map_err(at)?,
            "auth_basic_user_file" => level.auth_basic_user_file = Some((self.template(&d.args[0]).map_err(at)?, self.conf_prefix().to_path_buf())),
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! access_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub auth_basic: Option<Template>,
    pub auth_basic_at: String,
    pub secure_link: Option<Arc<crate::secure_link::SecureLink>>,
    pub auth_basic_user_file: Option<(Template, PathBuf)>,
    pub auth_delay: Duration,
    pub auth_request: Option<String>,
    pub auth_request_at: String,
    pub auth_request_set: Vec<OpOf<K>>,
    pub limit_req: K::LimitReq,
    pub limit_req_id: Option<usize>,
    pub limit_req_log_level: usize = 4,
    pub limit_req_status: u16 = 503,
    pub limit_req_dry_run: bool,
    pub limit_conn: K::LimitConn,
    pub limit_conn_id: Option<usize>,
    pub limit_conn_log_level: usize = 4,
    pub limit_conn_status: u16 = 503,
    pub limit_conn_dry_run: bool,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub access: Vec<(Option<crate::geo::Net>, bool)>,
    pub satisfy_any: bool,
    pub real_ip_header: String = "X-Real-IP".into(),
    pub real_ip_recursive: bool,
} } }
