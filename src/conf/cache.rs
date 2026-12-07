//! The cache module: the free functions that read cache paths and temp file levels.

use super::*;

type CachePath = ((String, u64), Vec<usize>, i64, (u64, u64), (crate::cache::Manager, crate::cache::Manager, bool));

pub(super) fn cache_path(args: &[String]) -> Result<CachePath, String> {
    let (mut zone, mut levels, mut inactive, mut limits, mut manager, mut loader, mut use_temp) = (None, Vec::new(), 600, (u64::MAX, 0), crate::cache::Manager::default(), crate::cache::Manager::default(), true);
    for a in args {
        let Some((name, value)) = a.split_once('=') else { return Err(format!("invalid parameter \"{a}\"")) };
        let ok = match name {
            "levels" => {
                let parsed: Option<Vec<usize>> = if value.is_empty() { Some(Vec::new()) } else { value.split(':').map(|l| matches!(l, "1" | "2").then(|| l.parse().unwrap())).collect() };
                levels = parsed.filter(|l| l.len() <= 3).ok_or_else(|| format!("invalid \"levels\" \"{a}\""))?;
                true
            }
            "use_temp_path" => matches!(value, "on" | "off").then(|| use_temp = value == "on").is_some(),
            "keys_zone" => {
                let (n, s) = value.split_once(':').ok_or_else(|| format!("invalid keys zone size \"{a}\""))?;
                let s = size(s).map_err(|_| format!("invalid keys zone size \"{a}\""))?;
                if s < 2 * page_size() { return Err(format!("keys zone \"{a}\" is too small")); }
                zone = Some((n.to_string(), s)).filter(|z| !z.0.is_empty());
                true
            }
            "inactive" => crate::expires::parse_time(value).map(|t| inactive = t).is_some(),
            "max_size" => offset(value).map(|n| limits.0 = n).is_ok(),
            "min_free" => offset(value).map(|n| limits.1 = n).is_ok(),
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

pub(super) fn temp_levels(args: &[String]) -> Option<Vec<usize>> {
    let levels: Vec<usize> = args.iter().map(|a| a.parse().ok().filter(|&n| n > 0 && a.bytes().all(|c| c.is_ascii_digit()))).collect::<Option<_>>()?;
    (levels.iter().sum::<usize>() <= 10).then_some(levels)
}
