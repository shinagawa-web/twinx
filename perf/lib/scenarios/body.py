from .cache import cached
from .shared import BACKEND, STATIC, TEXT, proxied

ORDER = 140

SLICE = 256 << 10
FILTERED = TEXT.replace("<li>", '<li class="item">')

SCENARIOS = [
    {"feature": "sub_filter", "name": "sub_filter, 64k of text", "path": "/static/64k.html",
     "server": "default_type text/html; sub_filter '<li>' '<li class=\"item\">'; sub_filter_once off; " + STATIC,
     "files": {"html/static/64k.html": TEXT},
     "expect": {**proxied(len(FILTERED)), "content-length": None, "last-modified": None}},
    {"feature": "mirror", "name": "mirror, 64k POST", "path": "/post", "post": True,
     "before": "map $upstream_status $mirrored { 200 1; default 0; }",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 128; }}",
     "server": "location / { mirror /mirror; proxy_pass http://backend; } "
               "location = /mirror { internal; proxy_pass http://backend$request_uri; log_subrequest on; "
               "access_log @prefix@/logs/mirror.log combined buffer=32k flush=1s if=$mirrored; }",
     "log": "logs/mirror.log", "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "slice", "name": "slice, 1m from the cache in 4 slices", "path": "/1m.bin", "primed": True,
     **cached(f"slice {SLICE}; proxy_cache_key $uri$is_args$args$slice_range; proxy_set_header Range $slice_range; "
              "proxy_cache_valid 206 1h; add_header X-Slice $slice_range;"),
     "accepts": BACKEND,
     "expect": {**proxied(1 << 20), "x-cache-status": "HIT", "x-slice": f"bytes=0-{SLICE - 1}"}},
    {"feature": "open_file_cache", "name": "static 4k, open_file_cache", "rounds": 9, "path": "/static/4k.bin",
     "server": "open_file_cache max=1000 inactive=20s; open_file_cache_valid 30s; " + STATIC,
     "files": {"html/static/4k.bin": 4096}, "expect": proxied(4096)},
]
