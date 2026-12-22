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

TLS = {"feature": "stream", "stream": True, "listen": "ssl", "before": UPSTREAM, "server": CERT + "proxy_pass backend;",
       "accepts": BACKEND, "path": "/", "expect": proxied(100), "rounds": 3, "seconds": 2}
PLAIN = {**TLS, "listen": "", "server": "proxy_pass backend;"}
M4, M1 = {"path": "/4k.bin", "expect": proxied(4096)}, {"path": "/1m.bin", "expect": proxied(1 << 20)}
NEW = {"close": True, "expect": CLOSED}
SCENARIOS += [
    {**TLS, "name": "s1 tls 100b"},
    {**PLAIN, "name": "s2 plain 100b"},
    {**TLS, **NEW, "name": "s3 tls new connection"},
    {**TLS, **NEW, "server": TLS["server"] + " ssl_ecdh_curve X25519;", "name": "s4 tls new connection x25519"},
    {**PLAIN, **NEW, "name": "s5 plain new connection"},
    {**TLS, **M4, "name": "s6 tls 4k"},
    {**TLS, **M1, "name": "s7 tls 1m"},
    {**TLS, **M1, "server": TLS["server"] + " proxy_buffer_size 64k;", "name": "s8 tls 1m buffer 64k"},
    {**PLAIN, **M1, "name": "s9 plain 1m"},
    {**TLS, "connections": 512, "name": "s10 tls 512 connections"},
    {**TLS, "connections": 8, "name": "s11 tls 8 connections"},
]
