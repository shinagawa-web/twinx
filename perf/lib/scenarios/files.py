from .shared import ANY, MTIME_HTTP, STATIC, TEXT, proxied

ORDER = 30

SCENARIOS = [
    {"feature": "static files", "name": "static 1m, 64 connections", "path": "/static/1m.bin",
     "server": "sendfile on; " + STATIC, "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "static files", "name": "static 4k", "rounds": 9, "path": "/static/4k.bin",
     "server": "sendfile on; " + STATIC, "files": {"html/static/4k.bin": 4096}, "expect": proxied(4096)},
    {"feature": "static files", "name": "try_files, to a 4k file", "rounds": 9, "path": "/none/x",
     "server": "sendfile on; root @prefix@/html; location /none/ { try_files $uri /static/4k.bin =404; }",
     "files": {"html/static/4k.bin": 4096}, "expect": proxied(4096)},
    {"feature": "static files", "name": "range, 4k of 1m", "path": "/static/1m.bin",
     "headers": ["Range: bytes=1000-5095"], "server": "sendfile on; " + STATIC, "files": {"html/static/1m.bin": 1 << 20},
     "expect": {"status": 206, "length": 4096, "content-range": "bytes 1000-5095/1048576"}},
    {"feature": "static files", "name": "304", "rounds": 9, "path": "/static/4k.bin",
     "headers": [f"If-Modified-Since: {MTIME_HTTP}"], "server": STATIC, "files": {"html/static/4k.bin": 4096},
     "expect": {"status": 304, "length": 0, "last-modified": MTIME_HTTP}},
    {"feature": "compression", "name": "gzip, 64k of text", "path": "/static/64k.txt",
     "headers": ["Accept-Encoding: gzip"],
     "server": "default_type text/plain; gzip on; gzip_types text/plain; " + STATIC,
     "files": {"html/static/64k.txt": TEXT}, "expect": {"status": 200, "content-encoding": "gzip"}},
    {"feature": "compression", "name": "gunzip, 64k of text", "path": "/static/64k.txt",
     "server": "gzip_static always; gunzip on; " + STATIC, "files": {"html/static/64k.txt": TEXT}, "gzipped": True,
     "expect": {"status": 200, "length": len(TEXT), "content-encoding": None}},
    {"feature": "compression", "name": "gzip_static, 64k of text", "rounds": 9, "path": "/static/64k.txt",
     "headers": ["Accept-Encoding: gzip"], "server": "sendfile on; gzip_static on; " + STATIC,
     "files": {"html/static/64k.txt": TEXT}, "gzipped": True,
     "expect": {"status": 200, "length": ANY, "content-encoding": "gzip"}},
]
