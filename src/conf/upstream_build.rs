use super::*;
use super::upstream::{HttpUpstream, Load};

impl HttpUpstream {
    pub(super) fn build(self, resolvers: &plain_build::BuiltResolvers) -> Upstream {
        let mut upstream = Upstream::new(self.peers);
        (upstream.name, upstream.keepalive, upstream.balance) = (self.name, self.keepalive, self.balance);
        upstream.resolving = self.resolving.into_iter().map(|(r, _)| r).collect();
        upstream.resolver = self.resolver.and_then(|(id, timeout)| resolvers.get(&id).map(|r| (Arc::clone(r), timeout)));
        (upstream.sticky_route, upstream.sticky_cookie, upstream.sticky_learn) = (self.sticky_route, self.sticky_cookie, self.sticky_learn.map(|l| Arc::new(crate::upstream::Learn::new(l))));
        upstream
    }
}

pub(super) type BuiltUpstreams = HashMap<String, Arc<Upstream>>;

pub(super) fn build_upstreams(upstreams: HashMap<String, HttpUpstream>, resolvers: &plain_build::BuiltResolvers) -> BuiltUpstreams {
    upstreams.into_iter().map(|(name, plain)| (name, Arc::new(plain.build(resolvers)))).collect()
}

impl Load {
    pub(super) fn run(self, groups: &BuiltUpstreams) -> Result<(), String> {
        match self {
            Load::Zone { group, at } => groups.get(&group).map_or(Ok(()), |up| up.share().map_err(|m| format!("{m} in {at}"))),
            Load::Resolve { group, zone, size } => {
                let Some(up) = groups.get(&group) else { return Ok(()) };
                let _ = up.memory.set(crate::shm::zone(&format!("http upstream {zone}"), size).map_err(|m| format!("{m} for zone \"{zone}\""))?);
                Ok(())
            }
            Load::Learn { group, at } => {
                let Some(learn) = groups.get(&group).and_then(|up| up.sticky_learn.as_ref()) else { return Ok(()) };
                let _ = learn.memory.set(crate::shm::zone(&format!("http sticky {}", learn.plain.zone.0), learn.plain.zone.1).map_err(|m| format!("{m} in {at}"))?);
                Ok(())
            }
        }
    }
}
