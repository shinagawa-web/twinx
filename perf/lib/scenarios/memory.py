from .shared import BACKEND, CERT, H2, OK, OK2, RETURN, STATIC, proxied

ORDER = 100

SCENARIOS = [
    *[{"feature": "slow clients", "kind": "memory", "client": "readers", "count": 50, **s} for s in (
        {"name": "static 10m, 50 slow readers", "path": "/static/10m.bin", "server": "sendfile on; " + STATIC,
         "files": {"html/static/10m.bin": 10 << 20}, "expect": proxied(10 << 20)},
        {"name": "proxied 10m, 50 slow readers", "path": "/10m.bin",
         "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}",
         "server": "location / { proxy_pass http://backend; }", "expect": proxied(10 << 20)},
        {"name": "TLS, static 10m, 50 slow readers", "path": "/static/10m.bin", "tls": True, "listen": "ssl",
         "server": CERT + STATIC, "files": {"html/static/10m.bin": 10 << 20},
         "expect": proxied(10 << 20)},
        {"name": "HTTP/2, static 10m, 50 slow readers", "path": "/static/10m.bin", "tls": True, "h2": True,
         "tool": "h2load", "listen": "ssl", "server": H2 + STATIC,
         "files": {"html/static/10m.bin": 10 << 20},
         "expect": {"status": 200, "length": 10 << 20, "version": "2"}})],
    *[{"feature": "slow clients", "kind": "memory", "client": "uploaders", "count": 50, "post": True,
       "path": "/upload", "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}",
       "name": name, "server": f"client_max_body_size 0; location / {{ proxy_pass http://backend; {more} }}",
       "expect": proxied(100)} for name, more in (
           ("10m uploads, 50 slow senders", ""),
           ("10m uploads, 50 slow senders, proxy_request_buffering off", "proxy_request_buffering off;"))],
    *[{"feature": "connections", "kind": "memory", "client": "idle", "count": 1000, "path": "/return", **s} for s in (
        {"name": "1000 idle connections", "server": RETURN, "expect": OK},
        {"name": "TLS, 1000 idle connections", "tls": True, "listen": "ssl", "server": CERT + RETURN,
         "expect": OK},
        {"name": "HTTP/2, 1000 idle connections", "tls": True, "h2": True, "tool": "h2load", "listen": "ssl",
         "server": H2 + RETURN, "expect": OK2})],
]
