use super::*;

pub(super) trait Build<T> {
    fn build(self, levels: &mut Levels) -> T;
}

#[derive(Default)]
pub(super) struct Levels(HashMap<*const LevelOf<kind::Plain>, (Arc<LevelOf<kind::Plain>>, Arc<Level>)>);

impl<T> Build<T> for T {
    fn build(self, _: &mut Levels) -> T {
        self
    }
}

impl<T> Build<Option<T>> for () {
    fn build(self, _: &mut Levels) -> Option<T> {
        None
    }
}

impl<T> Build<Vec<T>> for () {
    fn build(self, _: &mut Levels) -> Vec<T> {
        Vec::new()
    }
}

impl Build<Arc<Level>> for Arc<LevelOf<kind::Plain>> {
    fn build(self, levels: &mut Levels) -> Arc<Level> {
        let shared = match Arc::try_unwrap(self) {
            Ok(own) => return Arc::new(Build::<Level>::build(own, levels)),
            Err(shared) => shared,
        };
        let id = Arc::as_ptr(&shared);
        if let Some((_, built)) = levels.0.get(&id) { return Arc::clone(built) }
        let built = Arc::new(Build::<Level>::build(LevelOf::clone(&shared), levels));
        levels.0.insert(id, (shared, Arc::clone(&built)));
        built
    }
}

impl Build<Op> for OpOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> Op {
        match self {
            OpOf::Rewrite(rewrite) => Op::Rewrite(rewrite),
            OpOf::Return(code, text, at) => Op::Return(code, text, at),
            OpOf::Break => Op::Break,
            OpOf::Set(name, value) => Op::Set(name, value),
            OpOf::If(condition, body, level, written) => Op::If(condition, body.build(levels), level.build(levels), written),
        }
    }
}

impl Build<Vec<Op>> for Vec<OpOf<kind::Plain>> {
    fn build(self, levels: &mut Levels) -> Vec<Op> {
        self.into_iter().map(|op| Build::<Op>::build(op, levels)).collect()
    }
}

impl Build<Option<(Vec<String>, Arc<Level>, Written)>> for Option<(Vec<String>, Arc<LevelOf<kind::Plain>>, Written)> {
    fn build(self, levels: &mut Levels) -> Option<(Vec<String>, Arc<Level>, Written)> {
        self.map(|(methods, level, written)| (methods, level.build(levels), written))
    }
}

impl Build<SslTo> for SslToOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> SslTo {
        let SslToOf { session_reuse, certificate, certificate_text, certificate_key, password_file, certificate_vars, certificate_cache_id, certificate_cache, verify, trusted_certificate, crl, verify_depth, name, server_name, protocols, ciphers, conf_commands, tls_id, tls } = self;
        SslTo { session_reuse, certificate, certificate_text, certificate_key, password_file, certificate_vars, certificate_cache_id, certificate_cache: certificate_cache.build(levels), verify, trusted_certificate, crl, verify_depth, name, server_name, protocols, ciphers, conf_commands, tls_id, tls: tls.build(levels) }
    }
}
