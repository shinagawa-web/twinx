use async_trait::async_trait;
use bytes::Bytes;
use pingora::apps::HttpServerOptions;
use pingora::lb::selection::{Consistent, RoundRobin};
use pingora::lb::{Backend, LoadBalancer};
use pingora::listeners::tls::TlsSettings;
use pingora::modules::http::HttpModules;
use pingora::modules::http::compression::ResponseCompressionBuilder;
use pingora::prelude::*;
use pingora::tls::{pkey::PKey, x509::X509};
use pingora::utils::tls::CertKey;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

#[derive(Deserialize)]
struct Settings {
    listen: String,
    tls: Option<Files>,
    #[serde(default)]
    http2: bool,
    requests_per_connection: Option<u32>,
    #[serde(default)]
    gzip_level: u32,
    upstream: Option<String>,
    #[serde(default)]
    upstreams: Vec<String>,
    #[serde(default)]
    hash_uri: bool,
    host: Option<String>,
    #[serde(default)]
    upstream_tls: bool,
    #[serde(default)]
    upstream_http2: bool,
    #[serde(default)]
    upstream_close: bool,
    verify: Option<Verify>,
    #[serde(default)]
    forwarded_headers: bool,
    #[serde(default)]
    only_get: bool,
    replace_503: Option<String>,
}

#[derive(Deserialize)]
struct Files {
    certificate: String,
    key: String,
}

#[derive(Deserialize)]
struct Verify {
    name: String,
    ca: String,
    certificate: String,
    key: String,
}

enum Upstreams {
    One(HttpPeer),
    Turns(LoadBalancer<RoundRobin>),
    Hashed(LoadBalancer<Consistent>),
}

struct Proxy {
    settings: Settings,
    upstreams: Upstreams,
}

#[derive(Default)]
struct Ctx {
    failed: Option<Backend>,
    chosen: Option<Backend>,
    replaced: bool,
}

fn peer(s: &Settings, address: &str) -> HttpPeer {
    let mut peer = match &s.verify {
        Some(v) => {
            let chain = X509::stack_from_pem(&std::fs::read(&v.certificate).unwrap()).unwrap();
            let key = PKey::private_key_from_pem(&std::fs::read(&v.key).unwrap()).unwrap();
            let ca = X509::stack_from_pem(&std::fs::read(&v.ca).unwrap()).unwrap();
            let pair = Arc::new(CertKey::new(chain, key));
            let mut peer = HttpPeer::new_mtls(address, v.name.clone(), pair);
            peer.options.ca = Some(Arc::new(ca.into_boxed_slice()));
            peer
        }
        None => HttpPeer::new(address, s.upstream_tls, String::new()),
    };
    peer.options.verify_cert = s.verify.is_some();
    peer.options.verify_hostname = s.verify.is_some();
    if s.upstream_http2 {
        peer.options.set_http_version(2, 2);
    }
    peer
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = Ctx;
    fn new_ctx(&self) -> Ctx {
        Ctx::default()
    }

    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        modules.add_module(ResponseCompressionBuilder::enable(self.settings.gzip_level));
    }

    async fn request_filter(&self, session: &mut Session, _: &mut Ctx) -> Result<bool> {
        if self.settings.only_get {
            session.as_downstream_mut().drain_request_body().await?;
        }
        Ok(false)
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let backend = match &self.upstreams {
            Upstreams::One(peer) => return Ok(Box::new(peer.clone())),
            Upstreams::Turns(servers) => servers.select_with(b"", 16, |backend, ready| {
                ready && ctx.failed.as_ref() != Some(backend)
            }),
            Upstreams::Hashed(servers) => {
                let uri = &session.req_header().uri;
                let key = uri.path_and_query().map_or("/", |p| p.as_str());
                servers.select(key.as_bytes(), 16)
            }
        };
        let backend = backend.ok_or_else(|| Error::new(ErrorType::ConnectNoRoute))?;
        let address = *backend.addr.as_inet().unwrap();
        ctx.chosen = Some(backend);
        Ok(Box::new(HttpPeer::new(address, false, String::new())))
    }

    fn fail_to_connect(
        &self,
        _: &mut Session,
        _: &HttpPeer,
        ctx: &mut Ctx,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if let Some(chosen) = ctx.chosen.take() {
            ctx.failed = Some(chosen);
            error.set_retry(true);
        }
        error
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        request: &mut RequestHeader,
        _: &mut Ctx,
    ) -> Result<()> {
        let s = &self.settings;
        if s.only_get {
            request.set_method(http::Method::GET);
            let names: Vec<_> = request.headers.keys().cloned().collect();
            for name in names {
                request.remove_header(&name);
            }
            request.insert_header("Content-Length", "0")?;
        }
        if let Some(host) = &s.host {
            request.insert_header("Host", host)?;
        }
        if s.upstream_close {
            request.insert_header("Connection", "close")?;
        }
        if s.forwarded_headers {
            let client = session.client_addr().and_then(|a| a.as_inet());
            let client = client.map_or(String::new(), |a| a.ip().to_string());
            let before = request.headers.get("X-Forwarded-For");
            let all = match before.and_then(|v| v.to_str().ok()) {
                Some(before) => format!("{before}, {client}"),
                None => client.clone(),
            };
            request.insert_header("X-Real-IP", client)?;
            request.insert_header("X-Forwarded-For", all)?;
            request.insert_header("X-Forwarded-Proto", "http")?;
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if let Some(body) = &self.settings.replace_503
            && response.status == 503
        {
            ctx.replaced = true;
            response.set_status(200)?;
            response.insert_header("Content-Length", body.len())?;
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        if ctx.replaced {
            *body = None;
            if end {
                *body = self.settings.replace_503.clone().map(Bytes::from);
            }
        }
        Ok(None)
    }
}

fn main() {
    let opt = Opt::parse_args();
    let conf = std::fs::read_to_string(opt.conf.as_ref().unwrap()).unwrap();
    let settings: Settings = serde_yaml::from_str(&conf).unwrap();
    let upstreams = match &settings.upstream {
        Some(address) => Upstreams::One(peer(&settings, address)),
        None if settings.hash_uri => {
            Upstreams::Hashed(LoadBalancer::try_from_iter(&settings.upstreams).unwrap())
        }
        None => Upstreams::Turns(LoadBalancer::try_from_iter(&settings.upstreams).unwrap()),
    };
    let listen = settings.listen.clone();
    let tls = settings.tls.as_ref().map(|files| {
        let mut tls = TlsSettings::intermediate(&files.certificate, &files.key).unwrap();
        if settings.http2 {
            tls.enable_h2();
        }
        tls
    });
    let mut options = HttpServerOptions::default();
    options.keepalive_request_limit = settings.requests_per_connection;

    let mut server = Server::new(Some(opt)).unwrap();
    server.bootstrap();
    let proxy = Proxy {
        settings,
        upstreams,
    };
    let mut service = http_proxy_service(&server.configuration, proxy);
    service.app_logic_mut().unwrap().server_options = Some(options);
    match tls {
        Some(tls) => service.add_tls_with_settings(&listen, None, tls),
        None => service.add_tcp(&listen),
    }
    server.add_service(service);
    server.run_forever();
}
