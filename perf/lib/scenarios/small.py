from .http2 import H2, OK2
from .http3 import H3, OK3
from .shared import RETURN, STATIC, UNLIMITED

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
]
