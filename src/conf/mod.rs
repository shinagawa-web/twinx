use core::net::SocketAddr;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::Directive;
use crate::host::Host;
use crate::log::Format;
use crate::tls_names::conf_commands;
use crate::upstream::Peer;
use crate::vars::Template;
use twinx_engine::addr::Socket;
use twinx_engine::pass::{PassGroup, PlainPass};
use twinx_engine::conf::*;
pub use twinx_engine::conf::{BUILTIN, COOKIE_FLAGS, CookieFlags, CookiePattern, CookieRewrite, Fallback, GZIP_PROXIED, LEVELS, LISTEN_BACKLOG, Listening, Match, Ocsp, Refused, ServerName, SessionOptions, SockOpts, Stapling, TryFiles, User, Written, host_port, local_addr, size, unix_url};

mod build;
mod building;
mod cache_build;
mod journal_build;
mod log_build;
mod mail_build;
mod methods;
mod plain_build;
mod quic_build;
mod ssl_build;
mod stream_build;
mod upstream_build;
mod zone_build;
pub use building::{CacheZone, Config, Level, Location, Op, Proxy, Server, SslTo, build_refusing, command_line_error, kind};
#[cfg(test)]
pub use building::build_with;
#[cfg(test)]
pub use building::analyze;
pub(crate) use building::page_size;
pub use methods::{ConfigMethods, LevelMethods, SslToMethods};
#[cfg(test)]
use building::{Target, Upstream, build_implicit, build_passes, build_read};
#[cfg(test)]
use ssl_build::server_conf_commands;
#[cfg(test)]
use upstream_build::build_upstreams;

pub fn check_loading(text: &[u8], file: &Path, files: &impl twinx_engine::config::Files, host: &dyn Host) -> twinx_engine::report::Report {
    let names = crate::vars::Names::default();
    let mut built = ssl_build::Built::default().checking();
    let mut report = twinx_engine::report::check_loading(text, file, files, host, &mut |load, end| ssl_build::run(load, end, &names, &mut built));
    let _among = twinx_engine::place::among(report.read.clone());
    report.warnings.extend(built.take_warnings().into_iter().map(twinx_engine::report::Said::from));
    report
}

#[cfg(test)]
pub fn build(main: &[Directive], prefix: &Path) -> Result<Config, String> {
    tests::checks_as_it_replays(main, prefix, &crate::host::Os, Vec::new());
    build_with(main, prefix, &crate::host::Os)
}

#[cfg(test)]
mod tests;
