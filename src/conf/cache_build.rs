use super::*;
use super::cache::{CacheZonePlain, CacheZones};

pub(super) type BuiltCacheZones = HashMap<String, Arc<crate::cache::Zone>>;

pub(super) fn cache_zone_of(p: &CacheZonePlain) -> Arc<crate::cache::Zone> {
    let mut zone = crate::cache::Zone::unshared(p.path.clone(), &p.levels, p.inactive, p.limits, p.manager);
    zone.tag = p.tag;
    Arc::new(zone)
}

pub(super) fn cache_zones_of(zones: &CacheZones) -> BuiltCacheZones {
    zones.iter().map(|(name, p)| (name.clone(), cache_zone_of(p))).collect()
}

pub(super) fn file_cache_of((max, inactive): (u64, u64)) -> Arc<crate::ofc::Cache> {
    Arc::new(crate::ofc::Cache::new(max as usize, inactive))
}

pub(super) fn cache_zone(names: &crate::vars::Names, zones: &Arc<HashMap<String, Arc<crate::cache::Zone>>>, directive: &str, a: &str) -> Result<Option<CacheZone>, String> {
    match Template::parse_in(names, a)? {
        t if t.fixed().is_none() => Ok(Some(CacheZone::Named(t, super::http_block::cache_tag(directive), Arc::clone(zones)))),
        _ => (a != "off").then(|| zones.get(a).cloned().map(CacheZone::Fixed).ok_or_else(|| format!("\"{directive}\" zone \"{a}\" is unknown"))).transpose(),
    }
}
