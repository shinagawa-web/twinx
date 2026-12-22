FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
RUN apt-get update && apt-get install -y --no-install-recommends python3 wrk nghttp2-client openssl curl iproute2 linux-perf binutils && rm -rf /var/lib/apt/lists/*
COPY wrk_log.py /src/
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git gcc make libc6-dev libssl-dev libluajit-5.1-dev luajit \
  && git clone -q --depth 1 -b 4.2.0 https://github.com/wg/wrk /src/wrk && python3 /src/wrk_log.py /src/wrk \
  && CFLAGS="-I/usr/include/luajit-2.1" make -C /src/wrk WITH_LUAJIT=/usr WITH_OPENSSL=/usr && install /src/wrk/wrk /usr/local/bin/wrk
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py scenarios.py certs.py clients.py slow_upstream.py dns.py websocket.py report.lua post.lua chunked.lua /perf/
