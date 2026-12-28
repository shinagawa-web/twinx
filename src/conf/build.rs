use std::time::Duration;

use super::*;

pub(super) trait Build<T> {
    fn build(self, levels: &mut Levels) -> T;
}

fn each<P: Build<R>, R>(plain: Vec<P>, levels: &mut Levels) -> Vec<R> {
    plain.into_iter().map(|p| Build::<R>::build(p, levels)).collect()
}

#[derive(Default)]
pub(super) struct Levels(HashMap<*const LevelOf<kind::Plain>, (Arc<LevelOf<kind::Plain>>, Arc<Level>)>);

impl<T> Build<T> for T {
    fn build(self, _: &mut Levels) -> T {
        self
    }
}

impl Build<usize> for u64 {
    fn build(self, _: &mut Levels) -> usize {
        self as usize
    }
}

impl Build<Option<usize>> for Option<u64> {
    fn build(self, _: &mut Levels) -> Option<usize> {
        self.map(|n| n as usize)
    }
}

impl Build<(usize, usize)> for (u64, u64) {
    fn build(self, _: &mut Levels) -> (usize, usize) {
        (self.0 as usize, self.1 as usize)
    }
}

impl Build<(Vec<String>, usize, Duration)> for (Vec<String>, u64, Duration) {
    fn build(self, _: &mut Levels) -> (Vec<String>, usize, Duration) {
        (self.0, self.1 as usize, self.2)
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

macro_rules! level_build {
    ($($name:ident)*) => {
        impl Build<Level> for LevelOf<kind::Plain> {
            fn build(self, levels: &mut Levels) -> Level {
                Level { $( $name: Build::build(self.$name, levels), )* of: std::marker::PhantomData }
            }
        }
    };
}

twinx_engine::level_fields!(level_build);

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
            OpOf::Return(code, text, written) => Op::Return(code, text, written),
            OpOf::Break => Op::Break,
            OpOf::Set(name, value) => Op::Set(name, value),
            OpOf::If(condition, body, level, written) => Op::If(condition, body.build(levels), level.build(levels), written),
        }
    }
}

impl Build<Vec<Op>> for Vec<OpOf<kind::Plain>> {
    fn build(self, levels: &mut Levels) -> Vec<Op> {
        each(self, levels)
    }
}

impl Build<Option<(Vec<String>, Arc<Level>, Written)>> for Option<(Vec<String>, Arc<LevelOf<kind::Plain>>, Written)> {
    fn build(self, levels: &mut Levels) -> Option<(Vec<String>, Arc<Level>, Written)> {
        self.map(|(methods, level, written)| (methods, level.build(levels), written))
    }
}

impl Build<SslTo> for SslToOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> SslTo {
        let SslToOf { session_reuse, certificate, certificate_text, certificate_key, password_file, certificate_vars, certificate_cache_id, certificate_cache, verify, trusted_certificate, crl, verify_depth, name, server_name, protocols, ciphers, conf_commands, tls_id, tls, file_at } = self;
        SslTo { session_reuse, certificate, certificate_text, certificate_key, password_file, certificate_vars, certificate_cache_id, certificate_cache: certificate_cache.build(levels), verify, trusted_certificate, crl, verify_depth: verify_depth as usize, name, server_name, protocols, ciphers, conf_commands, tls_id, tls: tls.build(levels), file_at }
    }
}

impl Build<Location> for LocationOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> Location {
        let LocationOf { kind, path, level, auto_redirect, children, at, args } = self;
        Location { kind, path, level: level.build(levels), auto_redirect, children, at, args }
    }
}

pub(super) fn addrs(plain: Vec<Socket>) -> Vec<SocketAddr> {
    plain.iter().map(crate::unix::of).collect()
}

pub(super) fn keyed<T>(plain: Vec<(Socket, T)>) -> Vec<(SocketAddr, T)> {
    plain.into_iter().map(|(socket, value)| (crate::unix::of(&socket), value)).collect()
}

impl Build<Server> for ServerOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> Server {
        let ServerOf { listen, names, name, level, locations, children, ssl, tls: (), defaults, defaults_at, quic_defaults, backlogs, buffers, ipv6only_off, reuseport, sockopts, http2, proxy_protocol, sockets, binds, named, allows_connect, at, tables: () } = self;
        Server { listen: addrs(listen), names, name, level: level.build(levels), locations: each(locations, levels), children, ssl: addrs(ssl), tls: Default::default(), defaults: addrs(defaults), defaults_at: keyed(defaults_at), quic_defaults: addrs(quic_defaults), backlogs: keyed(backlogs), buffers: keyed(buffers).into_iter().map(|(addr, (quic, sizes))| (addr, (quic, sizes.map(|n| n.map(|n| n as usize))))).collect(), ipv6only_off: keyed(ipv6only_off), reuseport: keyed(reuseport), sockopts: keyed(sockopts), http2: addrs(http2), proxy_protocol: addrs(proxy_protocol), sockets: keyed(sockets), binds: addrs(binds), named, allows_connect, at, tables: Default::default() }
    }
}

impl Build<Config> for ConfigOf<kind::Plain> {
    fn build(self, levels: &mut Levels) -> Config {
        let ConfigOf { daemon, pid, lock_file, rlimit_nofile, rlimit_core, priority, cpu_affinity, master_process, shutdown_timeout, timer_resolution, working_directory, env, user, warnings, ignored, conflicts, advice, emerg_logs: (), alert_logs: (), crit_logs: (), notice_logs: (), warn_logs: (), logs: (), connections, workers, quic_bpf, transparent, temp_paths, servers, by_address: _, mail: (), stream: (), upstreams: (), caches: (), limit_zones, user_variables, capture_variables } = self;
        Config { daemon, pid, lock_file, rlimit_nofile, rlimit_core, priority, cpu_affinity, master_process, shutdown_timeout, timer_resolution, working_directory, env, user, warnings, ignored, conflicts, advice, emerg_logs: Default::default(), alert_logs: Default::default(), crit_logs: Default::default(), notice_logs: Default::default(), warn_logs: Default::default(), logs: Default::default(), connections: connections as usize, workers, quic_bpf, transparent, temp_paths, servers: each(servers, levels), by_address: Default::default(), mail: Default::default(), stream: Default::default(), upstreams: Default::default(), caches: Default::default(), limit_zones, user_variables, capture_variables }
    }
}
