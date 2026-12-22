from .shared import BACKEND, MTIME_HTTP, SLOW_UPSTREAM, SLOW_UPSTREAM_DELAY, proxied


def cached(more="", upstream=BACKEND, valid="1h", ahead=""):
    """Proxying to upstream through a cache, which tells whether a request was a HIT."""
    return {"before": "proxy_cache_path @prefix@/cache levels=1:2 keys_zone=C:10m;",
            "http": f"upstream backend {{ server 127.0.0.1:{upstream}; }}",
            "server": f"{ahead}location / {{ proxy_pass http://backend; proxy_cache C; proxy_cache_valid 200 {valid}; "
                      f"add_header X-Cache-Status $upstream_cache_status;{' ' + more if more else ''} }}"}


ORDER = 60

SCENARIOS = [
    {"feature": "proxy cache", "name": "proxy_cache, HIT", "path": "/proxy", "primed": True, **cached(),
     "expect": {**proxied(100), "x-cache-status": "HIT"}},
    {"feature": "proxy cache", "name": "proxy_cache, HIT of 1m", "path": "/1m.bin", "primed": True, **cached(),
     "expect": {**proxied(1 << 20), "x-cache-status": "HIT"}},
    {"feature": "proxy cache", "name": "proxy_cache, MISS stored, a key per request", "path": "/proxy",
     **cached("proxy_cache_key $request_id;"),
     "accepts": BACKEND, "expect": {**proxied(100), "x-cache-status": "MISS"}},
    {"feature": "proxy cache", "name": "proxy_cache, HIT, a key of 5 variables", "path": "/proxy",
     "headers": ["Cookie: session=0123456789abcdef", "Accept-Language: en-US,en;q=0.9"], "primed": True,
     **cached("proxy_cache_key $scheme$proxy_host$request_uri$cookie_session$http_accept_language;"),
     "expect": {**proxied(100), "x-cache-status": "HIT"}},
    {"feature": "proxy cache", "name": "proxy_cache, 304 from a HIT", "path": "/4k.bin", "primed": True,
     "headers": [f"If-Modified-Since: {MTIME_HTTP}"], **cached(),
     "expect": {"status": 304, "length": 0, "x-cache-status": "HIT"}},
    {"feature": "proxy cache", "name": "proxy_cache, range, 4k of a HIT of 1m", "path": "/1m.bin", "primed": True,
     "headers": ["Range: bytes=1000-5095"], **cached(),
     "expect": {"status": 206, "length": 4096, "content-range": "bytes 1000-5095/1048576", "x-cache-status": "HIT"}},
    {"feature": "proxy cache", "name": "proxy_cache, HIT of an answer with Vary", "path": "/vary", "primed": True,
     "headers": ["Accept-Language: ja"], **cached(),
     "expect": {**proxied(100), "x-cache-status": "HIT", "vary": "Accept-Language"}},
    {"feature": "proxy cache", "name": "proxy_cache, bypassed and not stored", "path": "/proxy",
     "headers": ["X-Bypass: 1"],
     **cached("proxy_cache_bypass $http_x_bypass; proxy_no_cache $http_x_bypass;"),
     "accepts": BACKEND, "expect": {**proxied(100), "x-cache-status": "BYPASS"}},
    {"feature": "proxy cache", "path": "/slow", "primed": True,
     "name": f"proxy_cache_use_stale updating, background update, upstream answering after "
             f"{SLOW_UPSTREAM_DELAY * 1000:.0f} ms",
     **cached("proxy_cache_use_stale updating; proxy_cache_background_update on;", SLOW_UPSTREAM, "1s"),
     "accepts": SLOW_UPSTREAM, "expect": proxied(100)},
    {"feature": "proxy cache", "path": "/slow",
     "name": f"proxy_cache_lock, a new key each second, upstream answering after {SLOW_UPSTREAM_DELAY * 1000:.0f} ms",
     **cached("proxy_cache_key $uri$sec; proxy_cache_lock on;", SLOW_UPSTREAM,
              ahead=r'if ($msec ~ "^(\d+)") { set $sec $1; } '),
     "accepts": SLOW_UPSTREAM, "expect": proxied(100)},
]
