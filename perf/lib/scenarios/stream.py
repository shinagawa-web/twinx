from .shared import BACKEND, BACKEND_TLS, CERT, proxied

ORDER = 120

UPSTREAM = f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}"
CLOSED = {**proxied(100), "connection": "close"}

SCENARIOS = [
    {"feature": "stream", "name": "stream, TCP proxy, 64 connections", "path": "/", "stream": True,
     "before": UPSTREAM, "server": "proxy_pass backend;", "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "stream", "name": "stream, TCP proxy, a new connection per session", "path": "/", "stream": True,
     "close": True, "before": UPSTREAM, "server": "proxy_pass backend;", "accepts": BACKEND, "expect": CLOSED},
    {"feature": "stream", "name": "stream, ssl_preread, the upstream by SNI", "path": "/", "stream": True,
     "close": True, "https": True, "host": "localhost",
     "before": "map $ssl_preread_server_name $chosen { localhost tls; default plain; } "
               f"upstream tls {{ server 127.0.0.1:{BACKEND_TLS}; }} "
               f"upstream plain {{ server 127.0.0.1:{BACKEND}; }}",
     "server": "ssl_preread on; proxy_pass $chosen;", "accepts": BACKEND, "expect": CLOSED},
    {"feature": "stream", "name": "stream, TLS ended, plain TCP behind", "path": "/", "stream": True,
     "listen": "ssl", "before": UPSTREAM, "server": CERT + "proxy_pass backend;", "accepts": BACKEND,
     "expect": proxied(100)},
]
