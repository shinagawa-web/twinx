from .shared import STATIC, proxied

ORDER = 31

CACHE = "open_file_cache max=1000 inactive=20s; open_file_cache_valid 30s; "

SCENARIOS = [
    {"feature": "static files", "name": "static 64k", "path": "/static/64k.bin",
     "server": "sendfile on; " + STATIC, "files": {"html/static/64k.bin": 1 << 16}, "expect": proxied(1 << 16)},
    *({"feature": "open_file_cache", "name": f"static {name}, sendfile and open_file_cache", "path": f"/static/{name}.bin",
       "server": "sendfile on; " + CACHE + STATIC, "files": {f"html/static/{name}.bin": size}, "expect": proxied(size)}
      for name, size in (("4k", 4096), ("64k", 1 << 16), ("1m", 1 << 20))),
]
