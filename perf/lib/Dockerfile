FROM ghcr.io/shinagawa-web/twinx/perf:f534ba4f138048b0
ENV PYTHONDONTWRITEBYTECODE=1
COPY bench.py certs.py clients.py slow_upstream.py app_backends.py dns.py peers.py site_app.py udp.py websocket.py report.lua post.lua chunked.lua proxy_protocol.lua gap.py /perf/
COPY scenarios /perf/scenarios/
