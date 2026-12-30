from .http2 import H2, OK2
from .http3 import H3, OK3
from .shared import BACKEND, RETURN, STATIC, UNLIMITED, proxied

ORDER = 115

FILES = {"html/static/4k.bin": 4096}


def small(version, name, listen, ok, server, path, length, **more):
    return {"feature": f"{version}, small files and the access log", "name": f"{version}, {name}, 32 streams on each of 8 connections",
            "tool": "h2load", "connections": 8, "streams": 32, "path": path, "listen": "ssl", "server": listen + UNLIMITED + server,
            "expect": {**ok, "length": length}, **({"h3": True} if version == "HTTP/3" else {}), **more}


LOG = {"log": "logs/access.log"}
SCENARIOS = [
    small(version, name, listen, ok, server, path, length, **more)
    for version, listen, ok in (("HTTP/2", H2, OK2), ("HTTP/3", H3, OK3))
    for name, server, path, length, more in (
        ("static 4k", STATIC, "/static/4k.bin", 4096, {"files": FILES}),
        ("return with a log", "access_log @prefix@/logs/access.log; " + RETURN, "/return", 3, LOG),
    )
] + [
    {"feature": "logging", "name": "proxy, access_log in the format main", "rounds": 9, "path": "/proxy",
     "before": "log_format main '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\"'; ",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}",
     "server": "location /proxy { access_log @prefix@/logs/access.log main; proxy_pass http://backend; }",
     "direct": BACKEND, "accepts": BACKEND, "expect": proxied(100), **LOG},
    *({"feature": "stream", "name": f"stream, TCP proxy, answers of {size}, {connections} connections", "path": f"/{size}.bin", "stream": True,
       "connections": connections, "before": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}", "server": "proxy_pass backend;",
       "accepts": BACKEND, "direct": BACKEND, "direct_path": f"/{size}.bin", "rounds": 5, "expect": proxied(length)}
      for size, length, connections in (("1m", 1 << 20, 64), ("10m", 10 << 20, 4))),
]
