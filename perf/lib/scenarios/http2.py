from .shared import BACKEND, H2, HEADERS, OK2, RETURN, STATIC, UNLIMITED

ORDER = 80

SCENARIOS = [
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, one stream on each of 64 connections", "tool": "h2load", "streams": 1,
     "path": "/return", "listen": "ssl", "server": H2 + UNLIMITED + RETURN, "expect": OK2},
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, 32 streams on each of 8 connections", "tool": "h2load",
     "connections": 8, "streams": 32, "path": "/return", "listen": "ssl", "server": H2 + UNLIMITED + RETURN, "expect": OK2},
    {"feature": "HTTP/2", "name": "HTTP/2, 32 streams on each of 8 connections, new ones after 1000 requests", "tool": "h2load",
     "connections": 8, "streams": 32, "requests": 1000, "path": "/return", "listen": "ssl", "server": H2 + RETURN, "expect": OK2},
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, static 1m, 8 streams on each of 8 connections", "tool": "h2load",
     "connections": 8, "streams": 8, "path": "/static/1m.bin", "listen": "ssl", "server": H2 + UNLIMITED + STATIC,
     "files": {"html/static/1m.bin": 1 << 20}, "expect": {**OK2, "length": 1 << 20}},
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, 64k POST proxied, 8 streams on each of 8 connections", "rounds": 9, "tool": "h2load",
     "connections": 8, "streams": 8, "post": True, "path": "/post", "listen": "ssl",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}",
     "server": H2 + UNLIMITED + "location / { proxy_pass http://backend; }", "accepts": BACKEND,
     "expect": {**OK2, "length": 100}},
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, proxied, 32 streams on each of 8 connections", "tool": "h2load",
     "connections": 8, "streams": 32, "path": "/proxy", "listen": "ssl",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 256; }}",
     "server": H2 + UNLIMITED + "location / { proxy_pass http://backend; }", "accepts": BACKEND,
     "expect": {**OK2, "length": 100}},
    {"feature": "HTTP/2, without a limit of requests on a connection", "name": "HTTP/2, 18 headers in full, 32 streams on each of 8 connections",
     "tool": "h2load", "connections": 8, "streams": 32, "literal": True, "path": "/return", "listen": "ssl",
     "headers": HEADERS, "server": H2 + UNLIMITED + RETURN, "expect": OK2},
]
