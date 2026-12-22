FROM ghcr.io/shinagawa-web/twinx/perf:20b306a1bcfbc6a4
RUN ln -sf /usr/local/bin/h2load-h3 /usr/local/bin/h2load
RUN apt-get update && apt-get install -y --no-install-recommends strace libc6-dbg gcc libc6-dev
RUN (. /etc/os-release && curl -fsS https://nginx.org/keys/nginx_signing.key -o /etc/apt/keyrings/nginx-dbg.asc && echo "deb [signed-by=/etc/apt/keyrings/nginx-dbg.asc] https://nginx.org/packages/debian/ $VERSION_CODENAME nginx" > /etc/apt/sources.list.d/nginx-dbg.list && apt-get update && apt-get install -y --no-install-recommends "nginx-dbg=${NGINX_VERSION}-${PKG_RELEASE}") || echo "no nginx-dbg"
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py peers.py site_app.py udp.py websocket.py report.lua post.lua chunked.lua proxy_protocol.lua /perf/
COPY scenarios /perf/scenarios/
COPY count.c /perf/
RUN gcc -O2 -fPIC -shared -funwind-tables -o /perf/count.so /perf/count.c -ldl
