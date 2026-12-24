FROM ghcr.io/shinagawa-web/twinx/perf:f534ba4f138048b0
RUN apt-get update && apt-get install -y --no-install-recommends libc6-dbg
RUN . /etc/os-release && curl -fsS https://nginx.org/keys/nginx_signing.key -o /etc/apt/keyrings/nginx-dbg.asc && echo "deb [signed-by=/etc/apt/keyrings/nginx-dbg.asc] https://nginx.org/packages/debian/ $VERSION_CODENAME nginx" > /etc/apt/sources.list.d/nginx-dbg.list && apt-get update && apt-get install -y --no-install-recommends "nginx-dbg=${NGINX_VERSION}-${PKG_RELEASE}"
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py peers.py site_app.py udp.py websocket.py report.lua post.lua chunked.lua proxy_protocol.lua /perf/
COPY scenarios /perf/scenarios/
RUN apt-get install -y --no-install-recommends gcc libc6-dev
COPY io.c /perf/
RUN gcc -O2 -fPIC -shared -o /perf/io.so /perf/io.c -ldl
