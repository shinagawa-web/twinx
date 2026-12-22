FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
RUN apt-get update && apt-get install -y --no-install-recommends python3 wrk openssl curl iproute2 linux-perf binutils gcc libc6-dev && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py websocket.py report.lua post.lua chunked.lua count.c /perf/
COPY scenarios /perf/scenarios/
RUN gcc -O2 -fPIC -shared -funwind-tables -o /perf/count.so /perf/count.c -ldl
