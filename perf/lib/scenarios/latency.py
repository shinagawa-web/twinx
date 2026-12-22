from .shared import CERT, H2, OK, OK2, RETURN, SLOW_UPSTREAM, STATIC, TEXT, UNLIMITED, proxied

ORDER = 90

SCENARIOS = [
    {"feature": "operation", "name": "return, 64 connections, reloading", "path": "/return", "reload": True,
     "server": RETURN, "expect": OK},
    {"feature": "operation", "name": "TLS, return, reloading 200 servers with certificates", "path": "/return", "reload": True, "listen": "ssl",
     "server": CERT + RETURN,
     "http": " ".join(f"server {{ listen 127.0.0.1:@port@ ssl; server_name s{i}.test; {CERT} return 200 ok; }}" for i in range(200)),
     "expect": OK},
    {"feature": "fairness", "name": "return, 16 connections, beside gzip of 5m", "kind": "beside", "path": "/return",
     "connections": 16, "beside": {"path": "/static/5m.txt", "connections": 4, "headers": ["Accept-Encoding: gzip"]},
     "server": "default_type text/plain; gzip on; gzip_types text/plain; " + RETURN + " " + STATIC,
     "files": {"html/static/5m.txt": (TEXT * 80)[:5 << 20]}, "expect": OK},
    {"feature": "fairness", "name": "TLS, return, 16 connections, beside full handshakes", "kind": "beside",
     "path": "/return", "connections": 16, "listen": "ssl", "beside": {"tool": "s_time", "path": "/return"},
     "server": CERT + RETURN, "expect": OK},
    {"feature": "first byte", "name": "first byte, return", "kind": "first", "path": "/return", "server": RETURN,
     "expect": OK},
    {"feature": "first byte", "name": "first byte, TLS", "kind": "first", "path": "/return", "listen": "ssl",
     "server": CERT + RETURN, "expect": OK},
    {"feature": "first byte", "name": "first byte, HTTP/2", "kind": "first", "tool": "h2load", "path": "/return",
     "listen": "ssl", "server": H2 + RETURN, "expect": OK2},
    {"feature": "first byte", "name": "first byte, proxied as it comes", "kind": "first", "path": "/first",
     "server": f"location / {{ proxy_pass http://127.0.0.1:{SLOW_UPSTREAM}; proxy_buffering off; }}",
     "expect": {"status": 200, "length": 100}},
    {"feature": "growth", "name": "return, a new connection per request, for 40 s", "path": "/return", "close": True,
     "seconds": 40, "rounds": 1, "server": RETURN, "expect": {**OK, "connection": "close"}},
    {"feature": "growth, without a limit of requests on a connection", "name": "HTTP/2, 32 streams on each of 8 connections, for 40 s", "tool": "h2load",
     "connections": 8, "streams": 32, "path": "/return", "listen": "ssl", "seconds": 40, "rounds": 1,
     "server": H2 + UNLIMITED + RETURN, "expect": OK2},
]
