use super::*;
use super::building::Upstream;
use super::upstream::{HttpUpstream, Load};

pub(super) fn built(plain: HttpUpstream, resolvers: &plain_build::BuiltResolvers) -> Upstream {
    let mut upstream = Upstream::new(plain.peers);
    (upstream.name, upstream.keepalive, upstream.balance) = (plain.name, plain.keepalive, plain.balance);
    upstream.resolving = plain.resolving.into_iter().map(|(r, _)| r).collect();
    upstream.resolver = plain.resolver.and_then(|(id, timeout)| resolvers.get(&id).map(|r| (Arc::clone(r), timeout)));
    (upstream.sticky_route, upstream.sticky_cookie, upstream.sticky_learn) = (plain.sticky_route, plain.sticky_cookie, plain.sticky_learn.map(|l| Arc::new(crate::upstream::Learn::new(l))));
    upstream
}

pub(super) type BuiltUpstreams = HashMap<String, Arc<Upstream>>;

pub(super) fn build_upstreams(upstreams: HashMap<String, HttpUpstream>, resolvers: &plain_build::BuiltResolvers) -> BuiltUpstreams {
    upstreams.into_iter().map(|(name, plain)| (name, Arc::new(built(plain, resolvers)))).collect()
}

pub(super) fn run(load: Load, groups: &BuiltUpstreams) -> Result<(), String> {
    match load {
        Load::Zone { group, at } => groups.get(&group).map_or(Ok(()), |up| up.share().map_err(|m| format!("{m} in {at}"))),
        Load::Resolve { group, zone, size } => {
            let Some(up) = groups.get(&group) else { return Ok(()) };
            let made = |kind: &str| crate::shm::zone(&format!("http {kind} {zone}"), size).map_err(|m| format!("{m} for zone \"{zone}\""));
            let _ = up.memory.set(made("upstream")?);
            up.share_placed(made("counts")?).map_err(|m| format!("{m} for zone \"{zone}\""))
        }
        Load::Learn { group, at } => {
            let Some(learn) = groups.get(&group).and_then(|up| up.sticky_learn.as_ref()) else { return Ok(()) };
            let _ = learn.memory.set(crate::shm::zone(&format!("http sticky {}", learn.plain.zone.0), learn.plain.zone.1).map_err(|m| format!("{m} in {at}"))?);
            Ok(())
        }
    }
}
