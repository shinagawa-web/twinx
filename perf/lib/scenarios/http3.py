from .shared import CERT, RETURN, STATIC, UNLIMITED

ORDER = 110

H3 = CERT + "listen 127.0.0.1:@port@ quic; http3 on; "
OK3 = {"status": 200, "length": 3, "version": "3"}

SCENARIOS = [
    {"feature": "HTTP/3, without a limit of requests on a connection", "name": "HTTP/3, one stream on each of 64 connections", "tool": "h2load", "h3": True, "streams": 1,
     "path": "/return", "listen": "ssl", "server": H3 + UNLIMITED + RETURN, "expect": OK3},
    {"feature": "HTTP/3, without a limit of requests on a connection", "name": "HTTP/3, 32 streams on each of 8 connections", "tool": "h2load", "h3": True,
     "connections": 8, "streams": 32, "path": "/return", "listen": "ssl", "server": H3 + UNLIMITED + RETURN, "expect": OK3},
    {"feature": "HTTP/3, without a limit of requests on a connection", "name": "HTTP/3, static 1m with quic_gso, 8 streams on each of 8 connections", "tool": "h2load",
     "h3": True, "connections": 8, "streams": 8, "path": "/static/1m.bin", "listen": "ssl",
     "server": H3 + UNLIMITED + "quic_gso on; " + STATIC, "files": {"html/static/1m.bin": 1 << 20},
     "expect": {**OK3, "length": 1 << 20}},
    {"feature": "first byte", "name": "first byte, HTTP/3", "kind": "first", "tool": "h2load", "h3": True, "path": "/return",
     "listen": "ssl", "server": H3 + RETURN, "expect": OK3},
]
