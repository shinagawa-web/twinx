use super::*;
use super::mail::{MailRead, MailServer};

pub(super) fn build_servers(read: Vec<MailRead>, logs: &super::log_build::BuiltLogs, resolvers: &plain_build::BuiltResolvers) -> Vec<Arc<crate::mail::Server>> {
    read.into_iter().map(|MailRead { server, error_log }| {
        let resolver = server.resolver.and_then(|id| resolvers.get(&id).cloned());
        Arc::new(server.build(logs.errors(&error_log), resolver))
    }).collect()
}

impl MailServer {
    fn build(self, error_log: Vec<(Arc<crate::log::Log>, usize)>, resolver: Option<Arc<Resolver>>) -> crate::mail::Server {
        let mut server = crate::mail::Server::new(self.listen, self.protocol, self.name, &self.capabilities, self.auth);
        (server.sockets, server.binds) = (self.sockets, self.binds);
        server.timeout = self.timeout;
        server.proxy_timeout = self.proxy_timeout;
        server.pass_error_message = self.pass_error_message;
        server.max_errors = self.max_errors;
        (server.proxy_protocol, server.send_proxy_protocol, server.smtp_auth, server.xclient) = (self.proxy_protocol, self.send_proxy_protocol, self.smtp_auth, self.xclient);
        server.auth_http_headers = self.auth_http_headers;
        server.real_ip_from = self.real_ip_from;
        server.resolver = resolver.map(|r| (r, self.resolver_timeout));
        server.client_buffer = self.client_buffer;
        (server.imap_client_buffer, server.proxy_buffer, server.auth_http_timeout) = (self.imap_client_buffer, self.proxy_buffer, self.auth_http_timeout);
        server.greeting_delay = self.greeting_delay;
        server.auth_http = self.auth_http;
        server.error_log = error_log;
        server.starttls = self.starttls;
        (server.ssl, server.verify, server.pass_client_cert) = (self.ssl, self.verify, self.pass_client_cert);
        server
    }
}
