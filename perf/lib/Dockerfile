FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703 AS h2load
RUN echo "deb http://deb.debian.org/debian trixie-backports main" > /etc/apt/sources.list.d/backports.list && apt-get update \
 && apt-get install -y --no-install-recommends g++ make pkg-config xz-utils curl ca-certificates libev-dev libc-ares-dev libssl-dev zlib1g-dev \
 && apt-get install -y --no-install-recommends -t trixie-backports libngtcp2-dev libngtcp2-crypto-ossl-dev libnghttp3-dev \
 && rm /usr/lib/*/libngtcp2*.so /usr/lib/*/libnghttp3.so
RUN mkdir /src && cd /src \
 && curl -fsSLo nghttp2.tar.xz https://github.com/nghttp2/nghttp2/releases/download/v1.69.0/nghttp2-1.69.0.tar.xz \
 && echo "1fb324b6ec2c56f6bde0658f4139ffd8209fa9e77ce98fd7a5f63af8d0e508ad  nghttp2.tar.xz" | sha256sum -c \
 && tar xf nghttp2.tar.xz --strip-components=1 \
 && ./configure -q --enable-app --enable-http3 --disable-shared CFLAGS=-O2 CXXFLAGS=-O2 \
 && make -s -j"$(nproc)" -C lib && make -s -j"$(nproc)" -C third-party liburlparse.la libllhttp.la && make -s -j"$(nproc)" -C src h2load \
 && install -s src/h2load /usr/local/bin/h2load

FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
RUN apt-get update && apt-get install -y --no-install-recommends python3 wrk libev4t64 openssl curl iproute2 linux-perf binutils strace && rm -rf /var/lib/apt/lists/*
COPY --from=h2load /usr/local/bin/h2load /usr/local/bin/
RUN h2load --help | grep -q -- --h3 && curl -V | grep -q HTTP3 && nginx -V 2>&1 | grep -q http_v3_module
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py packets.py peers.py profiles.py site_app.py udp.py websocket.py report.lua post.lua chunked.lua proxy_protocol.lua /perf/
COPY scenarios /perf/scenarios/
