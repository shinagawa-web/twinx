from .shared import OK

ORDER = 140

APP, UDP = 8095, 8096

BROWSER = [f"{k}: {v}" for k, v in (
    ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"),
    ("Accept-Encoding", "gzip, deflate, br, zstd"), ("Accept-Language", "ja,en-US;q=0.9,en;q=0.8"),
    ("Cache-Control", "max-age=0"), ("DNT", "1"), ("Priority", "u=0, i"),
    ("Referer", "https://shop.example.com/products?category=furniture&page=1"),
    ("Sec-CH-UA", '"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"'), ("Sec-CH-UA-Mobile", "?0"),
    ("Sec-CH-UA-Platform", '"Windows"'), ("Sec-Fetch-Dest", "document"), ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-User", "?1"), ("Upgrade-Insecure-Requests", "1"),
    ("Sec-GPC", "1"),
    ("Cookie", "session=7d1f0c52a94e4b0c8f3b6a1e2d5c9087; _ga=GA1.1.1482093377.1764547200; "
               "_ga_K3V9X2M1QZ=GS2.1.s1766361600$o4$g1$t1766362211$j52$l0$h0; cart=3f9a1c; theme=light"))]

HTTP = f"""
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    sendfile on;
    tcp_nopush on;
    keepalive_timeout 65;
    server_tokens off;
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_min_length 1024;
    gzip_types text/css application/javascript application/json image/svg+xml;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    upstream app {{
        server 127.0.0.1:{APP};
        keepalive 64;
    }}
"""

SERVER = """
        http2 on;
        keepalive_requests 1000000000;
        ssl_certificate /work/c.pem;
        ssl_certificate_key /work/k.pem;
        access_log @prefix@/logs/access.log combined;
        root @prefix@/html;
        client_max_body_size 20m;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options nosniff always;
        location /assets/ {
            expires 30d;
            try_files $uri =404;
        }
        location / {
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
"""

CSS = "".join(f".product-{i} .title {{ margin: {i % 7}px {i * 3 % 11}px; color: #{i * 7919 % 4096:03x}; }}\n"
              for i in range(100))[:4096]

SITE = {"feature": "a site as deployed", "tool": "h2load", "connections": 8, "streams": 8, "listen": "ssl", "headers": BROWSER,
        "backend": ["site_app.py", str(APP), "/work/site_app"], "before": HTTP, "server": SERVER, "log": "logs/access.log",
        "files": {"html/assets/site.css": CSS, "html/assets/hero.jpg": 200 << 10}}
SAFE = {"status": 200, "version": "2", "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff"}

SCENARIOS = [
    {**SITE, "name": "a site, its page proxied and gzipped", "path": "/products?category=furniture&page=2", "accepts": APP,
     "expect": {**SAFE, "content-encoding": "gzip", "vary": "Accept-Encoding", "content-type": "text/html; charset=utf-8",
                "cache-control": "private, no-cache", "x-forwarded-proto-seen": "https"}},
    {**SITE, "name": "a site, its 4k stylesheet", "path": "/assets/site.css",
     "expect": {**SAFE, "content-encoding": "gzip", "content-type": "text/css", "cache-control": "max-age=2592000"}},
    {**SITE, "name": "a site, a 200k image", "path": "/assets/hero.jpg",
     "expect": {**SAFE, "length": 200 << 10, "content-encoding": None, "content-type": "image/jpeg",
                "cache-control": "max-age=2592000"}},
    {"feature": "PROXY protocol", "name": "listen proxy_protocol, a new connection per request", "path": "/return",
     "close": True, "proxy_protocol": True, "listen": "proxy_protocol",
     "server": "set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; "
               'location = /return { add_header X-Client $remote_addr; return 200 "ok\\n"; }',
     "expect": {**OK, "connection": "close", "x-client": "203.0.113.7"}},
    {"feature": "stream", "name": "stream, UDP, one datagram each way", "tool": "udp", "path": "", "stream": True,
     "backend": ["udp.py", "serve", str(UDP)],
     "before": f"upstream datagrams {{ server 127.0.0.1:{UDP}; }}",
     "server": "listen 127.0.0.1:@port@ udp; proxy_responses 1; proxy_timeout 5s; proxy_pass datagrams;",
     "expect": {"echoed": 100, "same": True}},
]
