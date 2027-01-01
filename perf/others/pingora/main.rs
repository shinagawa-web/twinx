use async_trait::async_trait;
use pingora::prelude::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct Proxy {
    listen: String,
    upstream: String,
    host: String,
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = ();
    fn new_ctx(&self) {}

    async fn upstream_peer(&self, _: &mut Session, _: &mut ()) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(
            &self.upstream,
            false,
            String::new(),
        )))
    }

    async fn upstream_request_filter(
        &self,
        _: &mut Session,
        request: &mut RequestHeader,
        _: &mut (),
    ) -> Result<()> {
        request.insert_header("Host", &self.host)
    }
}

fn main() {
    let opt = Opt::parse_args();
    let conf = std::fs::read_to_string(opt.conf.as_ref().unwrap()).unwrap();
    let proxy: Proxy = serde_yaml::from_str(&conf).unwrap();
    let listen = proxy.listen.clone();

    let mut server = Server::new(Some(opt)).unwrap();
    server.bootstrap();
    let mut service = http_proxy_service(&server.configuration, proxy);
    service.add_tcp(&listen);
    server.add_service(service);
    server.run_forever();
}
