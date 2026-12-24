from .shared import ANY, BACKEND, DNS, ECHO, HEADERS, OK, SLOW_UPSTREAM, SLOW_UPSTREAM_DELAY, proxied

ORDER = 40

SCENARIOS = [
    {"feature": "proxying", "name": "proxy, 64 connections", "rounds": 9, "path": "/proxy",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; }}",
     "server": "location /proxy { proxy_pass http://backend; }",
     "direct": BACKEND, "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "upstream keepalive", "name": "proxy, 64 connections, keepalive 64", "rounds": 9, "path": "/proxy",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location /proxy { proxy_pass http://backend; }",
     "direct": BACKEND, "accepts": BACKEND, "expect": proxied(100)},
    *({"feature": "proxying", "name": f"proxy, 64 connections, keepalive {n}", "untraced": True, "path": "/proxy",
       "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive {n}; }}",
       "server": "location /proxy { proxy_pass http://backend; }",
       "accepts": BACKEND, "expect": proxied(100)} for n in (24, 30, 40)),
    {"feature": "proxying", "connections": 1000, "path": "/slowproxy",
     "name": f"proxy to an upstream answering after {SLOW_UPSTREAM_DELAY * 1000:.0f} ms, 1000 connections",
     "http": f"upstream slow {{ server 127.0.0.1:{SLOW_UPSTREAM}; }}",
     "server": "location /slowproxy { proxy_pass http://slow; }",
     "direct": SLOW_UPSTREAM, "accepts": SLOW_UPSTREAM, "expect": proxied(100)},
    {"feature": "proxying", "name": "proxy, 1m answer", "path": "/1m.bin",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; }", "accepts": BACKEND, "expect": proxied(1 << 20)},
    {"feature": "proxying", "name": "proxy, 64k POST", "path": "/post", "post": True,
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; }", "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "proxying", "name": "proxy, next_upstream", "path": "/proxy",
     "http": f"upstream flaky {{ server 127.0.0.1:1 max_fails=0; server 127.0.0.1:{BACKEND} max_fails=0; keepalive 64; }}",
     "server": "location / { proxy_pass http://flaky; }", "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "proxying", "name": "WebSocket, 125 bytes there and back", "tool": "websocket", "path": "/ws",
     "server": f"location /ws {{ proxy_pass http://127.0.0.1:{ECHO}; proxy_http_version 1.1; "
               'proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; }',
     "expect": {"status": 101, "echoed": 125}},
    {"feature": "proxying", "name": "proxy, 18 request headers, 4 set, 15 in the answer", "path": "/headers",
     "headers": HEADERS,
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; proxy_set_header Host $host; "
               "proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; "
               "proxy_set_header X-Forwarded-Proto $scheme; }",
     "accepts": BACKEND, "expect": {**proxied(100), "x-h15": "fifteen"}},
    {"feature": "proxying", "name": "proxy, cookies, redirects and headers rewritten", "path": "/rewritten",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; proxy_hide_header X-Hidden; "
               "proxy_redirect http://inner/ http://outer/; proxy_cookie_domain inner.test outer.test; "
               "proxy_cookie_path /in/ /out/; proxy_cookie_flags a secure httponly; }",
     "accepts": BACKEND, "expect": {**proxied(100), "x-hidden": None, "location": "http://outer/x",
                                    "set-cookie": ANY}},
    {"feature": "proxying", "name": "proxy, errors answered by error_page", "path": "/failing",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; proxy_intercept_errors on; error_page 503 =200 /out; } "
               'location = /out { return 200 "ok\\n"; }', "accepts": BACKEND, "expect": OK},
    {"feature": "proxying", "name": "proxy, 1m answer, proxy_buffering off", "path": "/1m.bin",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; proxy_buffering off; }",
     "accepts": BACKEND, "expect": proxied(1 << 20)},
    {"feature": "resolver", "name": "proxy to a name looked up", "path": "/proxy",
     "server": f"resolver 127.0.0.1:{DNS} ipv6=off; "
               f"location / {{ set $u backend.test; proxy_pass http://$u:{BACKEND}; }}",
     "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "proxying", "name": "proxy, not kept alive", "path": "/proxy",
     "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 0; }}",
     "server": "location / { proxy_pass http://backend; }", "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "proxying", "name": "proxy, 64k POST, its body and headers not passed on", "path": "/post",
     "post": True, "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}",
     "server": "location / { proxy_pass http://backend; proxy_method GET; proxy_pass_request_body off; "
               'proxy_pass_request_headers off; proxy_set_header Content-Length ""; }',
     "accepts": BACKEND, "expect": proxied(100)},
]
