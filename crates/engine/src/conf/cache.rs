use super::*;

pub const CACHE_DIRECTIVES: &[Spec] = &[
    ("open_log_file_cache", HSL, 1, 4, false),
    ("open_log_file_cache", SSM, 1, 4, false),
    ("client_body_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("proxy_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("proxy_store", HSL, 1, 1, false),
    ("proxy_store_access", HSL, 1, 3, false),
    ("fastcgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("fastcgi_store", HSL, 1, 1, false),
    ("fastcgi_store_access", HSL, 1, 3, false),
    ("fastcgi_temp_file_write_size", HSL, 1, 1, false),
    ("fastcgi_max_temp_file_size", HSL, 1, 1, false),
    ("scgi_temp_file_write_size", HSL, 1, 1, false),
    ("scgi_max_temp_file_size", HSL, 1, 1, false),
    ("uwsgi_temp_file_write_size", HSL, 1, 1, false),
    ("uwsgi_max_temp_file_size", HSL, 1, 1, false),
    ("uwsgi_cache", HSL, 1, 1, false),
    ("uwsgi_cache_key", HSL, 1, 1, false),
    ("uwsgi_cache_valid", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("uwsgi_no_cache", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_methods", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_min_uses", HSL, 1, 1, false),
    ("uwsgi_cache_revalidate", HSL, 1, 1, false),
    ("uwsgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_background_update", HSL, 1, 1, false),
    ("uwsgi_cache_lock", HSL, 1, 1, false),
    ("uwsgi_cache_lock_timeout", HSL, 1, 1, false),
    ("uwsgi_cache_lock_age", HSL, 1, 1, false),
    ("uwsgi_cache_max_range_offset", HSL, 1, 1, false),
    ("fastcgi_cache", HSL, 1, 1, false),
    ("fastcgi_cache_key", HSL, 1, 1, false),
    ("fastcgi_cache_valid", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("fastcgi_no_cache", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_methods", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_min_uses", HSL, 1, 1, false),
    ("fastcgi_cache_revalidate", HSL, 1, 1, false),
    ("fastcgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_background_update", HSL, 1, 1, false),
    ("fastcgi_cache_lock", HSL, 1, 1, false),
    ("fastcgi_cache_lock_timeout", HSL, 1, 1, false),
    ("fastcgi_cache_lock_age", HSL, 1, 1, false),
    ("fastcgi_cache_max_range_offset", HSL, 1, 1, false),
    ("proxy_cache", HSL, 1, 1, false),
    ("proxy_cache_valid", HSL, 1, usize::MAX, false),
    ("proxy_cache_lock", HSL, 1, 1, false),
    ("proxy_cache_lock_timeout", HSL, 1, 1, false),
    ("proxy_cache_lock_age", HSL, 1, 1, false),
    ("proxy_cache_min_uses", HSL, 1, 1, false),
    ("proxy_cache_max_range_offset", HSL, 1, 1, false),
    ("proxy_cache_use_stale", HSL, 1, usize::MAX, false),
    ("proxy_no_cache", HSL, 1, usize::MAX, false),
    ("proxy_cache_bypass", HSL, 1, usize::MAX, false),
    ("proxy_cache_key", HSL, 1, 1, false),
    ("proxy_cache_background_update", HSL, 1, 1, false),
    ("proxy_cache_convert_head", HSL, 1, 1, false),
    ("proxy_cache_methods", HSL, 1, usize::MAX, false),
    ("proxy_cache_revalidate", HSL, 1, 1, false),
    ("proxy_max_temp_file_size", HSL, 1, 1, false),
    ("proxy_temp_file_write_size", HSL, 1, 1, false),
    ("open_file_cache", HSL, 1, 2, false),
    ("open_file_cache_valid", HSL, 1, 1, false),
    ("open_file_cache_min_uses", HSL, 1, 1, false),
    ("open_file_cache_errors", HSL, 1, 1, false),
    ("scgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("scgi_cache", HSL, 1, 1, false),
    ("scgi_cache_key", HSL, 1, 1, false),
    ("scgi_cache_valid", HSL, 1, usize::MAX, false),
    ("scgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("scgi_no_cache", HSL, 1, usize::MAX, false),
    ("scgi_cache_methods", HSL, 1, usize::MAX, false),
    ("scgi_cache_min_uses", HSL, 1, 1, false),
    ("scgi_cache_revalidate", HSL, 1, 1, false),
    ("scgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("scgi_cache_background_update", HSL, 1, 1, false),
    ("scgi_cache_lock", HSL, 1, 1, false),
    ("scgi_cache_lock_timeout", HSL, 1, 1, false),
    ("scgi_cache_lock_age", HSL, 1, 1, false),
    ("scgi_cache_max_range_offset", HSL, 1, 1, false),
    ("scgi_store", HSL, 1, 1, false),
    ("scgi_store_access", HSL, 1, 3, false),
    ("uwsgi_store", HSL, 1, 1, false),
    ("uwsgi_store_access", HSL, 1, 3, false),
    ("uwsgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
];

type CachePath = ((String, u64), Vec<usize>, i64, (u64, u64), (crate::cache::Manager, crate::cache::Manager, bool));

pub fn cache_path(host: &dyn Host, args: &[String]) -> Result<CachePath, String> {
    let (mut zone, mut levels, mut inactive, mut limits, mut manager, mut loader, mut use_temp) = (None, Vec::new(), 600, (u64::MAX, 0), crate::cache::Manager::default(), crate::cache::Manager::default(), true);
    for a in args {
        let Some((name, value)) = a.split_once('=') else { return Err(format!("invalid parameter \"{a}\"")) };
        let ok = match name {
            "levels" => {
                let parsed: Option<Vec<usize>> = if value.is_empty() { Some(Vec::new()) } else { value.split(':').map(|l| matches!(l, "1" | "2").then(|| l.parse().unwrap())).collect() };
                levels = parsed.filter(|l| l.len() <= 3).ok_or_else(|| format!("invalid \"levels\" \"{a}\""))?;
                true
            }
            "use_temp_path" => {
                use_temp = match value { "on" => true, "off" => false, _ => return Err(format!("invalid use_temp_path value \"{a}\", it must be \"on\" or \"off\"")) };
                true
            }
            "keys_zone" => {
                let (n, s) = value.split_once(':').ok_or_else(|| format!("invalid keys zone size \"{a}\""))?;
                let s = size(s).map_err(|_| format!("invalid keys zone size \"{a}\""))?;
                if s < 2 * host.page_size() { return Err(format!("keys zone \"{a}\" is too small")); }
                zone = Some((n.to_string(), s)).filter(|z| !z.0.is_empty());
                true
            }
            "inactive" => crate::expires::parse_time(value).map(|t| inactive = t).is_some(),
            "max_size" => offset(value).map(|n| limits.0 = n).is_ok(),
            "min_free" if crate::nginx_version::since("1.19") => offset(value).map(|n| limits.1 = n).is_ok(),
            "manager_files" => atoi(value) && value.parse().map(|n| manager.files = n).is_ok(),
            "manager_sleep" => millis(value).map(|t| manager.sleep = t).is_ok(),
            "manager_threshold" => millis(value).map(|t| manager.threshold = t).is_ok(),
            "loader_files" => atoi(value) && value.parse().map(|n| loader.files = n).is_ok(),
            "loader_sleep" => millis(value).map(|t| loader.sleep = t).is_ok(),
            "loader_threshold" => millis(value).map(|t| loader.threshold = t).is_ok(),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        };
        if !ok { return Err(format!("invalid {name} value \"{a}\"")); }
    }
    Ok((zone.ok_or("\"proxy_cache_path\" must have \"keys_zone\" parameter")?, levels, inactive, limits, (manager, loader, use_temp)))
}

#[derive(Debug, Clone, PartialEq)]
pub struct CacheZonePlain {
    pub path: PathBuf,
    pub levels: Vec<usize>,
    pub size: u64,
    pub inactive: i64,
    pub limits: (u64, u64),
    pub manager: (crate::cache::Manager, crate::cache::Manager, bool),
    pub tag: &'static str,
}

#[derive(Debug, Clone)]
pub struct UnknownZone {
    id: usize,
    directive: String,
    name: String,
    at: String,
}

pub type CacheZones = HashMap<String, CacheZonePlain>;

pub fn temp_levels(args: &[String]) -> Option<Vec<usize>> {
    let levels: Vec<usize> = args.iter().map(|a| a.parse().ok().filter(|n| (1..=10).contains(n) && a.bytes().all(|c| c.is_ascii_digit()))).collect::<Option<_>>()?;
    (levels.iter().sum::<usize>() <= 10).then_some(levels)
}

pub fn file_cache_params(args: &[String]) -> Result<Option<(u64, u64)>, String> {
    let (mut off, mut max, mut inactive) = (false, 0, 60);
    for a in args {
        let bad = || format!("invalid \"open_file_cache\" parameter \"{a}\"");
        let digits = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit());
        if let Some(v) = a.strip_prefix("max=") {
            max = Some(v).filter(|v| digits(v)).and_then(|v| v.parse::<i64>().ok()).filter(|&n| n > 0).ok_or_else(bad)?;
        } else if let Some(v) = a.strip_prefix("inactive=") {
            inactive = crate::expires::parse_time(v).filter(|&t| t >= 0).ok_or_else(bad)?;
        } else if a == "off" {
            off = true;
        } else {
            return Err(bad());
        }
    }
    if off { return Ok(None); }
    if max == 0 { return Err("\"open_file_cache\" must have the \"max\" parameter".into()); }
    Ok(Some((max as u64, inactive as u64)))
}

fn store_against_cache(before: &[Directive], d: &Directive) -> Result<(), String> {
    if d.args[0] == "off" { return Ok(()) }
    let other = match d.name.split_once('_') { Some((module, "store")) => format!("{module}_cache"), Some((module, "cache")) => format!("{module}_store"), _ => return Ok(()) };
    if !before.iter().any(|b| b.name == other && b.args[0] != "off") { return Ok(()) }
    Err(crate::units::at(d, format!("\"{}\" directive is incompatible with \"{other}\"", d.name)))
}

fn store_of<'l>(level: &'l mut ReadLevel, directive: &str) -> &'l mut Option<Option<Template>> {
    match directive.split_once('_').map_or("", |(module, _)| module) { "proxy" => &mut level.proxy_store, "scgi" => &mut level.scgi_store, "uwsgi" => &mut level.uwsgi_store, _ => &mut level.fastcgi_store }
}

fn cache_name_of<'l>(level: &'l mut ReadLevel, directive: &str) -> &'l mut Option<(usize, String)> {
    match directive.split_once('_').map_or("", |(module, _)| module) { "proxy" => &mut level.proxy_cache_name, "scgi" => &mut level.scgi_cache_name, "uwsgi" => &mut level.uwsgi_cache_name, _ => &mut level.fastcgi_cache_name }
}

fn cache_valid(d: &Directive) -> Result<Vec<(Option<u16>, Duration)>, String> {
    let (time, statuses) = d.args.split_last().ok_or("invalid value")?;
    let time = seconds(time).map_err(|_| format!("invalid time value \"{time}\""))?;
    crate::cache::valid(statuses, time)
}

pub fn same_path(path: &Path, first: &str, at: Option<&str>) -> String {
    let name = path.to_string_lossy();
    let second = at.map(|at| format!(" and in {at}")).unwrap_or_default();
    format!("the same path name \"{}\" used in {first}{second}", name.strip_suffix('/').unwrap_or(&name))
}

pub type TempPaths = Vec<(PathBuf, Option<Vec<usize>>, Option<String>)>;

fn default_temp(host: &dyn Host, module: &str) -> String {
    if host.files().nginx_prefix().is_none() { return format!("{module}_temp") }
    format!("/var/cache/nginx/{}_temp", if module == "client_body" { "client" } else { module })
}

fn compared_path(host: &dyn Host, prefix: &Path, p: &str) -> PathBuf {
    host.files().nginx_prefix().unwrap_or(prefix).join(crate::try_files::os_path(if p.starts_with('/') { p } else { p.strip_suffix('/').unwrap_or(p) }))
}

pub fn place(paths: &mut TempPaths, path: PathBuf, levels: Option<&[usize]>, at: Option<&str>) -> Result<(), String> {
    let Some((_, other, first)) = paths.iter().find(|t| t.0.as_os_str() == path.as_os_str()) else {
        paths.push((path, levels.map(<[usize]>::to_vec), at.map(str::to_string)));
        return Ok(())
    };
    let first = first.as_deref().unwrap_or_default();
    let (Some(other), Some(levels)) = (other, levels) else { return Err(same_path(&path, first, at)) };
    if other == levels { return Ok(()) }
    let name = path.to_string_lossy();
    let name = name.strip_suffix('/').unwrap_or(&name);
    Err(match at {
        Some(at) => format!("the same path name \"{name}\" in {first} has the different levels than in {at}"),
        None => format!("the path name \"{name}\" in {first} has the same name as default path, but the different levels, you need to define default path in http section"),
    })
}

pub fn place_default(paths: &mut TempPaths, host: &dyn Host, prefix: &Path, module: &str, end: Option<&str>) -> Result<(), String> {
    let path = compared_path(host, prefix, &default_temp(host, module));
    if let Some((_, _, first)) = paths.iter().find(|t| t.1.is_none() && t.0.as_os_str() == path.as_os_str()) {
        return Err(same_path(&path, first.as_deref().unwrap_or_default(), end))
    }
    place(paths, path, Some(if module == "client_body" { &[] } else { &[1, 2] }), None)
}

pub fn written_paths(host: &dyn Host, prefix: &Path, http: &[Directive]) -> Option<TempPaths> {
    fn walk(host: &dyn Host, prefix: &Path, block: &[Directive], paths: &mut TempPaths) -> Option<()> {
        for d in block.iter().filter(|d| !DATA_BLOCKS.contains(&d.name.as_str())) {
            let levels = match d.name.as_str() {
                "proxy_cache_path" | "fastcgi_cache_path" | "scgi_cache_path" | "uwsgi_cache_path" => Some(None),
                "client_body_temp_path" | "proxy_temp_path" | "fastcgi_temp_path" | "scgi_temp_path" | "uwsgi_temp_path" => Some(Some(temp_levels(d.args.get(1..)?)?)),
                _ => None,
            };
            if let Some(levels) = levels { place(paths, compared_path(host, prefix, d.args.first()?), levels.as_deref(), Some(&d.at)).ok()? }
            walk(host, prefix, d.block.as_deref().unwrap_or_default(), paths)?;
        }
        Some(())
    }
    let mut paths = Vec::new();
    walk(host, prefix, http, &mut paths)?;
    Some(paths)
}

pub fn directories(host: &dyn Host, prefix: &Path, main: &[Directive]) -> Vec<(PathBuf, bool)> {
    let Some(mut paths) = written_paths(host, prefix, main) else { return Vec::new() };
    let given = |block: &[Directive], name: &str| block.iter().any(|d| d.name == name);
    for http in main.iter().filter(|d| d.name == "http").filter_map(|d| d.block.as_deref()) {
        for module in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
            let name = format!("{module}_temp_path");
            let used = !given(http, &name) && http.iter().any(|d| d.name == "server" && !given(d.block.as_deref().unwrap_or_default(), &name));
            if used && place_default(&mut paths, host, prefix, module, None).is_err() { return Vec::new() }
        }
    }
    paths.into_iter().map(|(path, _, at)| (path, at.is_none())).collect()
}

impl Builder<'_> {
    pub fn default_temp(&self, module: &str) -> String {
        default_temp(self.host, module)
    }

    pub fn default_temp_path(&mut self, module: &str, end: Option<&str>) -> Result<(), String> {
        let result = place_default(&mut self.temp_paths, self.host, self.prefix, module, end);
        self.failed_at_http_end |= result.is_err();
        result
    }

    pub fn compared_path(&self, p: &str) -> PathBuf {
        compared_path(self.host, self.prefix, p)
    }

    pub fn cache_path_clash(&self, order: &[&Directive]) -> Option<(usize, String)> {
        let mut seen: Vec<(PathBuf, Option<Vec<usize>>, &str)> = Vec::new();
        for d in order {
            let levels = match d.name.as_str() {
                "proxy_cache_path" | "fastcgi_cache_path" | "scgi_cache_path" | "uwsgi_cache_path" => None,
                "client_body_temp_path" | "proxy_temp_path" | "fastcgi_temp_path" | "scgi_temp_path" | "uwsgi_temp_path" => Some(temp_levels(d.args.get(1..)?)?),
                _ => continue,
            };
            let path = self.compared_path(d.args.first()?);
            match seen.iter().find(|s| s.0.as_os_str() == path.as_os_str()) {
                None => seen.push((path, levels, &d.at)),
                Some((_, other, first)) if other.is_none() || levels.is_none() => return Some((std::ptr::from_ref(*d) as usize, same_path(&path, first, Some(&d.at)))),
                Some((_, other, _)) if *other != levels => return None,
                Some(_) => {}
            }
        }
        None
    }

    fn zone_may_be_unread(&self) -> bool {
        self.analysis && !self.all_read(&[Context::Http])
    }

    fn cache_zone_check(&mut self, d: &Directive, ctx: u16) -> Result<(), String> {
        let (directive, a) = (&d.name, &d.args[0]);
        if self.template(a).map_err(|e| crate::units::at(d, e))?.fixed().is_none() || a == "off" { return Ok(()) }
        match self.zones.get(a) {
            None if ctx == HTTP => {
                self.unknown_zones.push(UnknownZone { id: std::ptr::from_ref(d) as usize, directive: directive.clone(), name: a.clone(), at: d.at.clone() });
                Ok(())
            }
            None if self.zone_may_be_unread() => {
                self.note(&d.at, format!("\"{directive}\" zone \"{a}\" is unknown"));
                Ok(())
            }
            None => Err(self.at_http_end(format!("\"{directive}\" zone \"{a}\" is unknown"), &d.at)),
            Some(z) if z.tag != super::http_block::cache_tag(directive) => Err(format!("the shared memory zone \"{a}\" is already declared for a different use in {}", d.at)),
            Some(_) => Ok(()),
        }
    }

    pub fn inherited_zones_check(&mut self, level: &ReadLevel) -> Result<(), String> {
        if self.zone_may_be_unread() { return Ok(()) }
        let used = [&level.proxy_cache_name, &level.fastcgi_cache_name, &level.uwsgi_cache_name, &level.scgi_cache_name];
        let unknown = used.into_iter().flatten().find_map(|(id, _)| self.unknown_zones.iter().find(|z| z.id == *id));
        let Some(UnknownZone { directive, name, at, .. }) = unknown.cloned() else { return Ok(()) };
        Err(self.at_http_end(format!("\"{directive}\" zone \"{name}\" is unknown"), &at))
    }

    pub fn unused_zones_check(&self) -> Result<(), String> {
        if let Some(name) = self.zero_zones.first() { return Err(format!("zero size shared memory zone \"{name}\"")) }
        if self.zone_may_be_unread() {
            for UnknownZone { directive, name, at, .. } in &self.unknown_zones { self.note(at, format!("\"{directive}\" zone \"{name}\" is unknown")) }
            return Ok(())
        }
        self.unknown_zones.first().map_or(Ok(()), |z| Err(format!("zero size shared memory zone \"{}\"", z.name)))
    }

    pub fn zero_zone(&mut self, name: &str) {
        if !self.zero_zones.iter().any(|z| z == name) { self.zero_zones.push(name.to_string()) }
    }

    pub fn cache_directive(&mut self, block: &[Directive], i: usize, d: &Directive, ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| crate::units::at(d, e);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "open_log_file_cache" => level.open_log_file_cache = log_cache_params(&d.args).map_err(at)?.map(|params| (std::ptr::from_ref(d) as usize, params)),
            "scgi_temp_path" => {
                level.scgi_temp_path = self.prefixed(&d.args[0]);
                level.scgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                self.temp_path(&d.args[0], &level.scgi_temp_levels, Some(&d.at))?;
            }
            "uwsgi_temp_path" => {
                level.uwsgi_temp_path = self.prefixed(&d.args[0]);
                level.uwsgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                self.temp_path(&d.args[0], &level.uwsgi_temp_levels, Some(&d.at))?;
            }
            "proxy_temp_file_write_size" => level.proxy_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())?),
            "proxy_cache" | "fastcgi_cache" | "scgi_cache" | "uwsgi_cache" => {
                store_against_cache(&block[..i], d)?;
                self.cache_zone_check(d, ctx)?;
                *cache_name_of(level, &d.name) = Some((std::ptr::from_ref(d) as usize, d.args[0].clone()));
                if d.args[0] != "off" { *store_of(level, &d.name) = None; }
            }
            "proxy_cache_valid" | "fastcgi_cache_valid" | "scgi_cache_valid" | "uwsgi_cache_valid" => {
                let valid = block[..=i].iter().filter(|v| v.name == d.name).map(|v| cache_valid(v).map_err(|e| crate::units::at(v, e)));
                let valid = valid.collect::<Result<Vec<_>, _>>()?.concat();
                match d.name.as_str() { "proxy_cache_valid" => level.proxy_cache_valid = valid, "scgi_cache_valid" => level.scgi_cache_valid = valid, "uwsgi_cache_valid" => level.uwsgi_cache_valid = valid, _ => level.fastcgi_cache_valid = valid }
            }
            "uwsgi_cache_key" => level.uwsgi_cache_key = Some(self.template(&d.args[0]).map_err(at)?),
            "scgi_cache_key" => level.scgi_cache_key = Some(self.template(&d.args[0]).map_err(at)?),
            "fastcgi_cache_key" => level.fastcgi_cache_key = Some(self.template(&d.args[0]).map_err(at)?),
            "proxy_cache_lock" => level.proxy_cache_lock = flag(d).map_err(at)?,
            "proxy_cache_lock_timeout" => level.proxy_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
            "proxy_cache_lock_age" => level.proxy_cache_lock_age = millis(&d.args[0]).map_err(at)?,
            "proxy_cache_min_uses" | "fastcgi_cache_min_uses" | "scgi_cache_min_uses" | "uwsgi_cache_min_uses" => *match d.name.as_str() { "proxy_cache_min_uses" => &mut level.proxy_cache_min_uses, "scgi_cache_min_uses" => &mut level.scgi_cache_min_uses, "uwsgi_cache_min_uses" => &mut level.uwsgi_cache_min_uses, _ => &mut level.fastcgi_cache_min_uses } = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "proxy_cache_max_range_offset" => level.proxy_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "proxy_cache_use_stale" => {
                level.proxy_cache_use_stale = bitmask::chosen(&d.name, &d.args).map_err(at)?;
            }
            "proxy_no_cache" | "proxy_cache_bypass" | "fastcgi_no_cache" | "fastcgi_cache_bypass" | "scgi_no_cache" | "scgi_cache_bypass" | "uwsgi_no_cache" | "uwsgi_cache_bypass" => {
                let names = &self.names;
                let all = block.iter().filter(|v| v.name == d.name).flat_map(|v| v.args.iter().map(move |a| Template::parse_in(names, a).map_err(|e| crate::units::at(v, e))));
                *match d.name.as_str() { "proxy_no_cache" => &mut level.proxy_no_cache, "proxy_cache_bypass" => &mut level.proxy_cache_bypass, "fastcgi_no_cache" => &mut level.fastcgi_no_cache, "scgi_no_cache" => &mut level.scgi_no_cache, "scgi_cache_bypass" => &mut level.scgi_cache_bypass, "uwsgi_no_cache" => &mut level.uwsgi_no_cache, "uwsgi_cache_bypass" => &mut level.uwsgi_cache_bypass, _ => &mut level.fastcgi_cache_bypass } = all.collect::<Result<_, _>>()?;
            }
            "proxy_cache_key" => level.proxy_cache_key = Some(self.template(&d.args[0]).map_err(at)?),
            "proxy_cache_background_update" => level.proxy_cache_background_update = flag(d).map_err(at)?,
            "proxy_cache_convert_head" => level.proxy_cache_convert_head = flag(d).map_err(at)?,
            "proxy_cache_methods" | "fastcgi_cache_methods" | "scgi_cache_methods" | "uwsgi_cache_methods" => {
                if let Some(a) = d.args.iter().find(|a| !["GET", "HEAD", "POST"].iter().any(|m| m.eq_ignore_ascii_case(a))) { return Err(at(format!("invalid value \"{a}\""))); }
                *match d.name.as_str() { "proxy_cache_methods" => &mut level.proxy_cache_post, "scgi_cache_methods" => &mut level.scgi_cache_post, "uwsgi_cache_methods" => &mut level.uwsgi_cache_post, _ => &mut level.fastcgi_cache_post } = d.args.iter().any(|a| a.eq_ignore_ascii_case("POST"));
            }
            "proxy_cache_revalidate" => level.proxy_cache_revalidate = flag(d).map_err(at)?,
            "fastcgi_cache_revalidate" => level.fastcgi_cache_revalidate = flag(d).map_err(at)?,
            "scgi_cache_revalidate" => level.scgi_cache_revalidate = flag(d).map_err(at)?,
            "fastcgi_cache_background_update" => level.fastcgi_cache_background_update = flag(d).map_err(at)?,
            "fastcgi_cache_lock" => level.fastcgi_cache_lock = flag(d).map_err(at)?,
            "fastcgi_cache_lock_timeout" => level.fastcgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
            "fastcgi_cache_lock_age" => level.fastcgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
            "fastcgi_cache_max_range_offset" => level.fastcgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "scgi_cache_background_update" => level.scgi_cache_background_update = flag(d).map_err(at)?,
            "scgi_cache_lock" => level.scgi_cache_lock = flag(d).map_err(at)?,
            "scgi_cache_lock_timeout" => level.scgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
            "scgi_cache_lock_age" => level.scgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
            "scgi_cache_max_range_offset" => level.scgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "uwsgi_cache_revalidate" => level.uwsgi_cache_revalidate = flag(d).map_err(at)?,
            "uwsgi_cache_background_update" => level.uwsgi_cache_background_update = flag(d).map_err(at)?,
            "uwsgi_cache_lock" => level.uwsgi_cache_lock = flag(d).map_err(at)?,
            "uwsgi_cache_lock_timeout" => level.uwsgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
            "uwsgi_cache_lock_age" => level.uwsgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
            "uwsgi_cache_max_range_offset" => level.uwsgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
            "fastcgi_cache_use_stale" | "scgi_cache_use_stale" | "uwsgi_cache_use_stale" => {
                *match d.name.as_str() { "scgi_cache_use_stale" => &mut level.scgi_cache_use_stale, "uwsgi_cache_use_stale" => &mut level.uwsgi_cache_use_stale, _ => &mut level.fastcgi_cache_use_stale } = bitmask::chosen(&d.name, &d.args).map_err(at)?;
            }
            "proxy_max_temp_file_size" => level.proxy_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())?,
            "proxy_temp_path" => {
                level.proxy_temp_path = self.prefixed(&d.args[0]);
                level.proxy_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                self.temp_path(&d.args[0], &level.proxy_temp_levels, Some(&d.at))?;
            }
            "fastcgi_temp_path" => {
                level.fastcgi_temp_path = self.prefixed(&d.args[0]);
                level.fastcgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                self.temp_path(&d.args[0], &level.fastcgi_temp_levels, Some(&d.at))?;
            }
            "client_body_temp_path" => {
                level.body_temp_path = self.prefixed(&d.args[0]);
                level.body_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                self.temp_path(&d.args[0], &level.body_temp_levels, Some(&d.at))?;
            }
            "fastcgi_temp_file_write_size" => level.fastcgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())?),
            "fastcgi_max_temp_file_size" => level.fastcgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())?,
            "scgi_temp_file_write_size" => level.scgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())?),
            "scgi_max_temp_file_size" => level.scgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())?,
            "uwsgi_temp_file_write_size" => level.uwsgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())?),
            "uwsgi_max_temp_file_size" => level.uwsgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())?,
            "open_file_cache" => level.open_file_cache_params = file_cache_params(&d.args).map_err(at)?.map(|params| (std::ptr::from_ref(d) as usize, params)),
            "open_file_cache_valid" => level.open_file_cache_use.valid = seconds(&d.args[0]).map_err(|_| invalid())?.as_secs(),
            "open_file_cache_min_uses" => level.open_file_cache_use.min_uses = Some(&d.args[0]).filter(|a| !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit())).and_then(|a| a.parse::<i64>().ok())
                .ok_or_else(|| at("\"open_file_cache_min_uses\" directive invalid number".into()))? as u64,
            "open_file_cache_errors" => level.open_file_cache_use.errors = flag(d).map_err(at)?,
            "proxy_store" | "fastcgi_store" | "scgi_store" | "uwsgi_store" => {
                if !d.args[0].is_empty() || crate::nginx_version::before("1.27") { store_against_cache(&block[..i], d)?; }
                *store_of(level, &d.name) = match d.args[0].as_str() { "off" => None, "" if crate::nginx_version::since("1.27") => return Err(at("empty path".into())), "on" => Some(None), a => Some(Some(self.template(a).map_err(at)?)) };
                if d.args[0] != "off" { *cache_name_of(level, &d.name) = None; }
            }
            "proxy_store_access" | "fastcgi_store_access" | "scgi_store_access" | "uwsgi_store_access" => *match d.name.as_str() { "proxy_store_access" => &mut level.proxy_store_access, "scgi_store_access" => &mut level.scgi_store_access, "uwsgi_store_access" => &mut level.uwsgi_store_access, _ => &mut level.fastcgi_store_access } = crate::dav::access(&d.args).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! cache_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub log_cache: K::LogCache,
    pub open_log_file_cache: Option<(usize, crate::log::LogCachePlain)>,
    pub body_temp_path: PathBuf,
    pub body_temp_levels: Vec<usize>,
    pub fastcgi_store: Option<Option<Template>>,
    pub fastcgi_store_access: u32 = 0o600,
    pub fastcgi_temp_file_write_size: Option<K::Size>,
    pub fastcgi_max_temp_file_size: K::Size = 1 << 30,
    pub fastcgi_temp_path: PathBuf,
    pub fastcgi_temp_levels: Vec<usize> = vec![1, 2],
    pub scgi_temp_file_write_size: Option<K::Size>,
    pub scgi_max_temp_file_size: K::Size = 1 << 30,
    pub scgi_temp_path: PathBuf,
    pub scgi_temp_levels: Vec<usize> = vec![1, 2],
    pub uwsgi_temp_file_write_size: Option<K::Size>,
    pub uwsgi_max_temp_file_size: K::Size = 1 << 30,
    pub uwsgi_temp_path: PathBuf,
    pub uwsgi_temp_levels: Vec<usize> = vec![1, 2],
    pub fastcgi_cache: K::CacheZone,
    pub fastcgi_cache_name: Option<(usize, String)>,
    pub fastcgi_cache_key: Option<Template>,
    pub fastcgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub fastcgi_cache_bypass: Vec<Template>,
    pub fastcgi_no_cache: Vec<Template>,
    pub fastcgi_cache_post: bool,
    pub fastcgi_cache_min_uses: u64 = 1,
    pub fastcgi_cache_revalidate: bool,
    pub fastcgi_cache_use_stale: Vec<String>,
    pub fastcgi_cache_background_update: bool,
    pub fastcgi_cache_lock: bool,
    pub fastcgi_cache_lock_timeout: Duration = crate::cache::LOCK_TIMEOUT,
    pub fastcgi_cache_lock_age: Duration = crate::cache::LOCK_TIMEOUT,
    pub fastcgi_cache_max_range_offset: Option<u64>,
    pub proxy_cache: K::CacheZone,
    pub proxy_cache_name: Option<(usize, String)>,
    pub proxy_cache_lock: bool,
    pub proxy_cache_lock_timeout: Duration = crate::cache::LOCK_TIMEOUT,
    pub proxy_cache_lock_age: Duration = crate::cache::LOCK_TIMEOUT,
    pub proxy_cache_valid: Vec<(Option<u16>, Duration)>,
    pub proxy_cache_min_uses: u64 = 1,
    pub proxy_cache_max_range_offset: Option<u64>,
    pub proxy_cache_use_stale: Vec<String>,
    pub proxy_no_cache: Vec<Template>,
    pub proxy_cache_bypass: Vec<Template>,
    pub proxy_cache_key: Option<Template>,
    pub proxy_cache_background_update: bool,
    pub proxy_cache_convert_head: bool = true,
    pub proxy_cache_post: bool,
    pub proxy_cache_revalidate: bool,
    pub proxy_temp_file_write_size: Option<K::Size>,
    pub proxy_max_temp_file_size: K::Size = 1 << 30,
    pub proxy_temp_path: PathBuf,
    pub proxy_temp_levels: Vec<usize> = vec![1, 2],
    pub proxy_store: Option<Option<Template>>,
    pub proxy_store_access: u32 = 0o600,
    pub open_file_cache: K::FileCache,
    pub open_file_cache_params: Option<(usize, (u64, u64))>,
    pub open_file_cache_use: crate::ofc::Use = crate::ofc::Use { valid: 60, min_uses: 1, errors: false },
    pub scgi_cache: K::CacheZone,
    pub scgi_cache_name: Option<(usize, String)>,
    pub scgi_cache_key: Option<Template>,
    pub scgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub scgi_cache_bypass: Vec<Template>,
    pub scgi_no_cache: Vec<Template>,
    pub scgi_cache_post: bool,
    pub scgi_cache_min_uses: u64 = 1,
    pub scgi_cache_revalidate: bool,
    pub scgi_cache_use_stale: Vec<String>,
    pub scgi_cache_background_update: bool,
    pub scgi_cache_lock: bool,
    pub scgi_cache_lock_timeout: Duration = crate::cache::LOCK_TIMEOUT,
    pub scgi_cache_lock_age: Duration = crate::cache::LOCK_TIMEOUT,
    pub scgi_cache_max_range_offset: Option<u64>,
    pub uwsgi_cache: K::CacheZone,
    pub uwsgi_cache_name: Option<(usize, String)>,
    pub uwsgi_cache_key: Option<Template>,
    pub uwsgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub uwsgi_cache_bypass: Vec<Template>,
    pub uwsgi_no_cache: Vec<Template>,
    pub uwsgi_cache_post: bool,
    pub uwsgi_cache_min_uses: u64 = 1,
    pub uwsgi_cache_revalidate: bool,
    pub uwsgi_cache_use_stale: Vec<String>,
    pub uwsgi_cache_background_update: bool,
    pub uwsgi_cache_lock: bool,
    pub uwsgi_cache_lock_timeout: Duration = crate::cache::LOCK_TIMEOUT,
    pub uwsgi_cache_lock_age: Duration = crate::cache::LOCK_TIMEOUT,
    pub uwsgi_cache_max_range_offset: Option<u64>,
    pub scgi_store: Option<Option<Template>>,
    pub scgi_store_access: u32 = 0o600,
    pub uwsgi_store: Option<Option<Template>>,
    pub uwsgi_store_access: u32 = 0o600,
} } }

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::config::{Files, Unread, tests::Mem};
    use crate::conf::tests::Literals;
    use crate::host::Host;

    struct Prefixed(Option<&'static str>);

    impl Files for Prefixed {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { Mem(Vec::new()).read(path).map(|(text, _)| (text, ())) }
        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> { Mem(Vec::new()).bytes(path, limit) }
        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { None }
        fn nginx_prefix(&self) -> Option<&Path> { self.0.map(Path::new) }
    }

    struct Checked(Prefixed);

    const NGINX: Checked = Checked(Prefixed(Some("/etc/nginx")));
    const SERVER: Checked = Checked(Prefixed(None));

    impl Host for Checked {
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { Ok(Box::new(())) }
        fn files(&self) -> &dyn Files { &self.0 }
    }

    fn error(host: &dyn Host, http: &str) -> Option<String> {
        let main = crate::config::parse(&format!("events {{ }}\nhttp {{\n{http}\nserver {{ listen 8080; }}\n}}\n"), Path::new("t.conf"), &Mem(Vec::new())).unwrap();
        crate::conf::check(&main, Path::new("/p"), host, Vec::new()).0.err().map(|r| r.error)
    }

    fn used(name: &str, first: usize, second: usize) -> Option<String> {
        Some(format!("the same path name \"{name}\" used in t.conf:{first} and in t.conf:{second}"))
    }

    const CACHES: [&str; 4] = ["proxy", "fastcgi", "scgi", "uwsgi"];
    const TEMPS: [&str; 5] = ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"];

    #[test]
    fn a_cache_path_and_a_temp_path_of_the_same_name_are_refused_in_either_order() {
        for (cache, temp) in CACHES.iter().flat_map(|c| TEMPS.map(|t| (c, t))) {
            let (cache, temp) = (format!("{cache}_cache_path /s keys_zone=a:1m;"), format!("{temp}_temp_path /s;"));
            assert_eq!(error(&NGINX, &format!("{cache}\n{temp}")), used("/s", 3, 4), "{cache} {temp}");
            assert_eq!(error(&NGINX, &format!("{temp}\n{cache}")), used("/s", 3, 4), "{temp} {cache}");
        }
        for (http, want) in [
            ("proxy_cache_path /s keys_zone=a:1m;\nserver { location / {\nproxy_temp_path /s; } }", used("/s", 3, 5)),
            ("server {\nproxy_temp_path /s; }\nproxy_cache_path /s keys_zone=a:1m;", used("/s", 4, 5)),
            ("proxy_cache_path /s keys_zone=a:1m;\nproxy_temp_path /s;\nproxy_cache_path /s keys_zone=b:1m;", used("/s", 3, 4)),
            ("proxy_cache_path s/ keys_zone=a:1m;\nproxy_temp_path /etc/nginx/s;", used("/etc/nginx/s", 3, 4)),
            ("proxy_cache_path /s/ keys_zone=a:1m;\nproxy_temp_path /s/;", used("/s", 3, 4)),
            ("proxy_cache_path /s/ keys_zone=a:1m;\nproxy_temp_path /s;\nscgi_cache_path /t keys_zone=b:1m;\nscgi_cache_path /t/ keys_zone=c:1m;", None),
            ("proxy_temp_path /s 99;\nproxy_cache_path /s keys_zone=a:1m;", Some("\"proxy_temp_path\" directive invalid value in t.conf:3".into())),
        ] {
            assert_eq!(error(&NGINX, http), want, "{http}");
        }
    }

    #[test]
    fn default_temp_paths_are_those_of_the_nginx_org_builds_only_for_an_nginx_prefix() {
        for module in TEMPS {
            let own = format!("{module}_temp");
            let packaged = format!("/var/cache/nginx/{}_temp", if module == "client_body" { "client" } else { module });
            let other = if module == "proxy" { "scgi" } else { "proxy" };
            let levels = |path: &str| format!("{other}_temp_path {path} 2 2;");
            let default = |path: &str| Some(format!("the path name \"{path}\" in t.conf:3 has the same name as default path, but the different levels, you need to define default path in http section"));
            let cache = |path: &str| format!("proxy_cache_path {path} keys_zone=a:1m;");
            assert_eq!([error(&NGINX, &levels(&packaged)), error(&NGINX, &levels(&own))], [default(&packaged), None]);
            assert_eq!([error(&SERVER, &levels(&packaged)), error(&SERVER, &levels(&own))], [None, default(&format!("/p/{own}"))]);
            assert_eq!([error(&NGINX, &cache(&packaged)), error(&NGINX, &cache(&own))], [used(&packaged, 3, 5), None]);
            assert_eq!([error(&SERVER, &cache(&packaged)), error(&SERVER, &cache(&own))], [None, used(&format!("/p/{own}"), 3, 5)]);
        }
    }

    #[test]
    fn default_temp_paths_and_buffers_are_checked_module_by_module() {
        let modules = ["proxy", "fastcgi", "uwsgi", "scgi"];
        for (i, temp) in modules.iter().enumerate() {
            let cache = format!("proxy_cache_path /var/cache/nginx/{temp}_temp keys_zone=a:1m;");
            let path = used(&format!("/var/cache/nginx/{temp}_temp"), 3, 6);
            for (j, sized) in modules.iter().enumerate() {
                let bad = format!("{sized}_buffers 1 4k;");
                let buffers = Some(format!("there must be at least 2 \"{sized}_buffers\" in t.conf:6"));
                let (outer, inner) = (if j <= i { &buffers } else { &path }, if j < i { &buffers } else { &path });
                assert_eq!(error(&NGINX, &format!("{cache} {bad}\n")), *outer, "{temp} {sized}");
                assert_eq!(error(&NGINX, &format!("{cache} server {{ {bad} }}\n")), *outer, "{temp} {sized}");
                assert_eq!(error(&NGINX, &format!("{cache} server {{ location / {{ {bad} }} }}\n")), *inner, "{temp} {sized}");
                assert_eq!(error(&NGINX, &format!("{cache} server {{ {temp}_temp_path /t; {bad} }}\n")), if j <= i { buffers.clone() } else { path.clone() }, "{temp} {sized}");
            }
            assert_eq!(error(&NGINX, &format!("{cache} server {{ {temp}_cache z; }}\n")), path, "{temp}");
        }
    }

    #[test]
    fn a_default_temp_path_comes_before_a_syntax_error_after_http() {
        let checked = |host: &Checked, text: &str| crate::report::check(text.as_bytes(), Path::new("t.conf"), &host.0, host).error.map(|e| e.to_string());
        let syntax = |line: usize| Some(format!("unexpected \"}}\" in t.conf:{line}"));
        for module in TEMPS {
            let packaged = format!("/var/cache/nginx/{}_temp", if module == "client_body" { "client" } else { module });
            let other = if module == "proxy" { "scgi" } else { "proxy" };
            let cache = format!("proxy_cache_path {packaged} keys_zone=a:1m;");
            let levels = format!("{other}_temp_path {packaged} 2 2;");
            let default = Some(format!("the path name \"{packaged}\" in t.conf:3 has the same name as default path, but the different levels, you need to define default path in http section"));
            let closed = |line: &str| format!("events {{ }}\nhttp {{\n{line}\nserver {{ listen 8080; }}\n}}\n}}\n");
            assert_eq!(checked(&NGINX, &closed(&cache)), used(&packaged, 3, 5));
            assert_eq!(checked(&NGINX, &closed(&levels)), default);
            assert_eq!(checked(&SERVER, &closed(&cache)), syntax(6));
            assert_eq!(checked(&NGINX, &closed(&format!("{cache} {module}_temp_path /t;"))), syntax(6));
            assert_eq!(checked(&NGINX, &format!("events {{ }}\nhttp {{\n{cache}\n}}\n}}\n")), syntax(5));
        }
    }

    #[test]
    fn a_default_temp_path_comes_before_a_refused_directive_after_http() {
        let checked = |host: &Checked, text: &str| crate::report::check(text.as_bytes(), Path::new("t.conf"), &host.0, host).error.map(|e| e.to_string());
        for (later, refused) in [
            ("nosuch 1;", "unknown directive \"nosuch\" in t.conf:6"),
            ("proxy_pass http://a;", "\"proxy_pass\" directive is not allowed here in t.conf:6"),
            ("worker_processes 1 2;", "invalid number of arguments in \"worker_processes\" directive in t.conf:6"),
        ] {
            let text = format!("events {{ }}\nhttp {{\nproxy_cache_path /var/cache/nginx/proxy_temp keys_zone=a:1m;\nserver {{ listen 8080; }}\n}}\n{later}\n");
            assert_eq!(checked(&NGINX, &text), used("/var/cache/nginx/proxy_temp", 3, 5));
            assert_eq!(checked(&SERVER, &text).as_deref(), Some(refused));
        }
    }

    #[test]
    fn a_default_temp_path_taken_in_a_later_server_comes_before_an_unknown_zone_of_its_module() {
        let modules = ["proxy", "fastcgi", "uwsgi", "scgi"];
        for (i, temp) in TEMPS.iter().enumerate() {
            let packaged = format!("/var/cache/nginx/{}_temp", if *temp == "client_body" { "client" } else { temp });
            let other = if *temp == "proxy" { "scgi" } else { "proxy" };
            let path = Some(format!("the path name \"{packaged}\" in t.conf:4 has the same name as default path, but the different levels, you need to define default path in http section"));
            for (j, zone) in modules.iter().enumerate() {
                let unknown = Some(format!("\"{zone}_cache\" zone \"z\" is unknown in t.conf:6"));
                let want = if i <= j + 1 { &path } else { &unknown };
                assert_eq!(error(&NGINX, &format!("server {{ {zone}_cache z; }}\nserver {{ {other}_temp_path {packaged} 2 2; }}")), *want, "{temp} {zone}");
            }
        }
    }
}
