from .shared import ANY, BACKEND, OK, RETURN, proxied

PEERS = range(8101, 8109)
BEHIND = {"backend": ["peers.py", "/work/peers", *map(str, PEERS)], "accepts": PEERS[0]}
SERVERS = " ".join(f"server 127.0.0.1:{p};" for p in PEERS)

ORDER = 130

PROXY = {"path": "/proxy",
         "http": f"upstream backend {{ zone backend 64k; server 127.0.0.1:{BACKEND}; keepalive 64; }}",
         "server": "location /proxy { proxy_pass http://backend; }",
         "direct": BACKEND, "accepts": BACKEND, "expect": proxied(100)}
ON_TWO = "proxy, worker_processes 2 on 2 CPUs"

SCENARIOS = [
    {"feature": "workers", "name": ON_TWO, "workers": 2, **PROXY},
    {"feature": "workers", "name": "proxy, worker_processes 1 on 1 CPU, load on 2", "load_cpus": 2, "scales_to": ON_TWO, **PROXY},
    {"feature": "workers", "name": "return, a new connection per request, worker_processes 2 on 2 CPUs", "workers": 2,
     "path": "/return", "close": True, "server": RETURN, "expect": {**OK, "connection": "close"}},
    {"feature": "load balancing", "name": "proxy to 8 servers, least_conn, with a zone", "path": "/proxy",
     "primed": True, **BEHIND,
     "http": f"upstream backend {{ zone backend 64k; least_conn; {SERVERS} keepalive 256; }}",
     "server": "location / { proxy_pass http://backend; }",
     "expect": {**proxied(100), "x-peer": str(PEERS[1])}},
    {"feature": "load balancing", "name": "proxy to 8 servers, hash consistent", "path": "/proxy",
     "primed": True, **BEHIND,
     "http": f"upstream backend {{ hash $request_uri consistent; {SERVERS} keepalive 256; }}",
     "server": "location / { proxy_pass http://backend; }",
     "expect": {**proxied(100), "x-peer": ANY}},
]
