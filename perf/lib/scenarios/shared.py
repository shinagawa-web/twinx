ANY = "any"
SLOW = 1000
BACKEND, BACKEND_TLS, BACKEND_H2, SLOW_UPSTREAM, ECHO = 8090, 8490, 8190, 8091, 8092
BACKEND_VERIFIED, DNS = 8491, 8053
SLOW_UPSTREAM_DELAY = 0.1
POST_SIZE = 64 << 10
MTIME, MTIME_HTTP = 1767225600, "Thu, 01 Jan 2026 00:00:00 GMT"

RETURN = 'location = /return { return 200 "ok\\n"; }'
OK = {"status": 200, "length": 3, "connection": "keep-alive"}
STATIC = "root @prefix@/html; location /static/ { }"
CERT = "ssl_certificate /work/c.pem; ssl_certificate_key /work/k.pem; "
H2 = CERT + "http2 on; "
UNLIMITED = "keepalive_requests 1000000000; "
OK2 = {"status": 200, "length": 3, "version": "2"}
EC = "ssl_certificate /work/ec.pem; ssl_certificate_key /work/ec.key; "
HEADERS = [f"{k}: {v}" for k, v in (
    ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    ("Accept-Language", "en-US,en;q=0.9,ja;q=0.8"), ("Cache-Control", "max-age=0"), ("DNT", "1"),
    ("Priority", "u=0, i"), ("Referer", "https://www.example.com/a/page/before/this/one?with=arguments"),
    ("Sec-CH-UA", '"Chromium";v="140", "Not=A?Brand";v="24"'), ("Sec-CH-UA-Mobile", "?0"),
    ("Sec-CH-UA-Platform", '"Linux"'), ("Sec-Fetch-Dest", "document"), ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-User", "?1"), ("Upgrade-Insecure-Requests", "1"),
    ("X-Request-ID", "2f1c9a6e-5b0d-4f6f-9a55-0c8b7e3d1f42"), ("X-Forwarded-For", "203.0.113.7"),
    ("Cookie", "session=" + "0123456789abcdef" * 64))]
TEXT = " ".join(f"word{i * 7919 % 5000} <li>item {i}</li>" for i in range(3000))[:64 << 10]


def proxied(length):
    return {"status": 200, "length": length, "connection": "keep-alive"}
