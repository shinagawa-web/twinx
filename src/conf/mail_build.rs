use super::*;
use super::build::{addrs, keyed};
use super::building::Resolver;
use super::mail::{MailRead, MailServer};

pub(super) fn build_servers(read: Vec<MailRead>, logs: &super::log_build::BuiltLogs, resolvers: &plain_build::BuiltResolvers) -> Vec<Arc<crate::mail::Server>> {
    read.into_iter().map(|MailRead { server, error_log, .. }| {
        let resolver = server.resolver.and_then(|id| resolvers.get(&id).cloned());
        Arc::new(built(server, logs.errors(&error_log), resolver))
    }).collect()
}

fn built(plain: MailServer, error_log: Vec<(Arc<crate::log::Log>, usize)>, resolver: Option<Arc<Resolver>>) -> crate::mail::Server {
    let mut server = crate::mail::Server::new(addrs(plain.listen), plain.protocol, plain.name, &plain.capabilities, plain.auth);
    (server.sockets, server.binds) = (keyed(plain.sockets), addrs(plain.binds));
    server.timeout = plain.timeout;
    server.proxy_timeout = plain.proxy_timeout;
    server.pass_error_message = plain.pass_error_message;
    server.max_errors = plain.max_errors;
    (server.proxy_protocol, server.send_proxy_protocol, server.smtp_auth, server.xclient) = (addrs(plain.proxy_protocol), plain.send_proxy_protocol, plain.smtp_auth, plain.xclient);
    server.auth_http_headers = plain.auth_http_headers;
    server.real_ip_from = plain.real_ip_from;
    server.resolver = resolver.map(|r| (r, plain.resolver_timeout));
    server.client_buffer = plain.client_buffer as usize;
    (server.imap_client_buffer, server.proxy_buffer, server.auth_http_timeout) = (plain.imap_client_buffer as usize, plain.proxy_buffer as usize, plain.auth_http_timeout);
    server.greeting_delay = plain.greeting_delay;
    server.auth_http = plain.auth_http;
    server.error_log = error_log;
    server.starttls = plain.starttls;
    (server.ssl, server.verify, server.pass_client_cert) = (addrs(plain.ssl), plain.verify, plain.pass_client_cert);
    server
}
