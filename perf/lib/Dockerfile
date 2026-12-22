FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
RUN apt-get update && apt-get install -y --no-install-recommends python3 wrk nghttp2-client openssl curl iproute2 linux-perf binutils strace
RUN (. /etc/os-release && curl -fsS https://nginx.org/keys/nginx_signing.key -o /etc/apt/keyrings/nginx-dbg.asc && echo "deb [signed-by=/etc/apt/keyrings/nginx-dbg.asc] https://nginx.org/packages/debian/ $VERSION_CODENAME nginx" > /etc/apt/sources.list.d/nginx-dbg.list && apt-get update && apt-get install -y --no-install-recommends "nginx-dbg=${NGINX_VERSION}-${PKG_RELEASE}") || echo "no nginx-dbg"
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py peers.py websocket.py report.lua post.lua chunked.lua /perf/
COPY scenarios /perf/scenarios/
