from .shared import ANY, BACKEND, OK, STATIC, proxied

ORDER = 110

POOL = f"upstream backend {{ server 127.0.0.1:{BACKEND}; keepalive 64; }}"
FILE = {"html/static/4k.bin": 4096}


def networks(n):
    return [f"10.{i // 256}.{i % 256}.0/24" for i in range(n)]


def with_middle(entries, middle):
    half = len(entries) // 2
    return " ".join(entries[:half] + [middle] + entries[half + 1:])


MAP = " ".join(f"/old/page-{i} /new/page-{i};" for i in range(1000))
GEO = with_middle([f"{net} net-{i};" for i, net in enumerate(networks(1000))], "127.0.0.0/24 net-500;")
RULES = with_middle([f"deny {net};" for net in networks(999)] + ["deny all;"], "allow 127.0.0.1;")
USERS = "".join(f"user{i}:$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.\n" for i in range(10))

SCENARIOS = [
    {"feature": "limits", "name": "proxy, limit_req and limit_conn, below the limits", "path": "/proxy",
     "before": "limit_req_zone $binary_remote_addr zone=requests:10m rate=100000r/s; "
               "limit_conn_zone $binary_remote_addr zone=connections:10m;",
     "http": POOL,
     "server": "location / { limit_req zone=requests burst=1000 nodelay; limit_conn connections 200; "
               "add_header X-Limit-Req $limit_req_status; add_header X-Limit-Conn $limit_conn_status; "
               "proxy_pass http://backend; }",
     "accepts": BACKEND, "expect": {**proxied(100), "x-limit-req": "PASSED", "x-limit-conn": "PASSED"}},
    {"feature": "limits", "name": "limit_req, most requests refused", "path": "/proxy", "primed": True,
     "before": "limit_req_zone $binary_remote_addr zone=requests:10m rate=1r/s;",
     "http": POOL,
     "server": "location / { limit_req zone=requests; limit_req_status 429; error_page 429 =200 /busy; "
               "proxy_pass http://backend; } "
               'location = /busy { add_header X-Limit-Req $limit_req_status; return 200 "ok\\n"; }',
     "expect": {**OK, "x-limit-req": "REJECTED"}},
    {"feature": "access", "name": "proxy, auth_request to a proxied check", "path": "/proxy",
     "http": POOL,
     "server": "location / { auth_request /auth; auth_request_set $checked $upstream_http_vary; "
               "add_header X-Checked $checked; proxy_pass http://backend; } "
               "location = /auth { internal; proxy_pass http://backend/vary; proxy_method HEAD; proxy_pass_request_body off; "
               'proxy_set_header Content-Length ""; proxy_set_header X-Original-URI $request_uri; }',
     "accepts": BACKEND, "expect": {**proxied(100), "x-checked": "Accept-Language"}},
    {"feature": "access", "name": "proxy, auth_request, 64k chunked answer", "path": "/chunked.html",
     "http": POOL,
     "server": "location / { auth_request /auth; auth_request_set $checked $upstream_http_vary; "
               "add_header X-Checked $checked; proxy_pass http://backend; } "
               "location = /auth { internal; proxy_pass http://backend/vary; proxy_method HEAD; proxy_pass_request_body off; "
               'proxy_set_header Content-Length ""; proxy_set_header X-Original-URI $request_uri; }',
     "accepts": BACKEND, "expect": {"status": 200, "length": ANY, "x-checked": "Accept-Language"}, "nginx_too": {"transfer-encoding": "chunked"}},
    {"feature": "logging", "name": "proxy, X-Forwarded-For and an access log", "path": "/proxy", "headers": ["X-Forwarded-For: 203.0.113.7"], "log": "logs/access.log",
     "http": POOL, "server": "access_log @prefix@/logs/access.log; location / { proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_pass http://backend; }",
     "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "logging", "name": "static 4k, X-Forwarded-For and an access log", "path": "/static/4k.bin", "headers": ["X-Forwarded-For: 203.0.113.7"], "log": "logs/access.log",
     "server": "access_log @prefix@/logs/access.log; sendfile on; " + STATIC, "files": FILE, "expect": proxied(4096)},
    {"feature": "logging", "name": "proxy, auth_request, the user in the access log", "path": "/proxy", "log": "logs/access.log",
     "before": "log_format users '$remote_addr - $checked [$time_local] \"$request\" $status $body_bytes_sent';",
     "http": POOL,
     "server": "access_log @prefix@/logs/access.log users; location / { auth_request /auth; auth_request_set $checked $upstream_http_vary; "
               "proxy_set_header X-User $checked; proxy_pass http://backend; } "
               "location = /auth { internal; proxy_pass http://backend/vary; proxy_method HEAD; proxy_pass_request_body off; "
               'proxy_set_header Content-Length ""; proxy_set_header X-Original-URI $request_uri; }',
     "accepts": BACKEND, "expect": proxied(100)},
    {"feature": "access", "name": "static 4k, auth_basic", "path": "/static/4k.bin",
     "headers": ["Authorization: Basic dXNlcjU6cGFzc3dvcmQ="],
     "server": 'satisfy any; deny all; auth_basic "closed"; auth_basic_user_file @prefix@/conf/htpasswd; '
               "sendfile on; " + STATIC,
     "files": {**FILE, "conf/htpasswd": USERS}, "expect": proxied(4096)},
    {"feature": "access", "name": "static 4k, allow and deny with 1000 rules", "path": "/static/4k.bin",
     "server": RULES + " sendfile on; " + STATIC, "files": FILE, "expect": proxied(4096)},
    {"feature": "variables", "name": "return, map of 1000 keys", "path": "/old/page-500",
     "before": f"map $uri $moved {{ {MAP} }}",
     "server": 'location / { add_header X-Moved $moved; return 200 "ok\\n"; }',
     "expect": {**OK, "x-moved": "/new/page-500"}},
    {"feature": "variables", "name": "return, geo of 1000 networks", "path": "/return",
     "before": f"geo $network {{ default none; {GEO} }}",
     "server": 'location / { add_header X-Network $network; return 200 "ok\\n"; }',
     "expect": {**OK, "x-network": "net-500"}},
    {"feature": "access", "name": "return, real_ip from X-Forwarded-For", "path": "/return",
     "headers": ["X-Forwarded-For: 203.0.113.7, 10.0.0.5"],
     "server": "set_real_ip_from 127.0.0.1; set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For; "
               "real_ip_recursive on; "
               'location / { add_header X-Client $remote_addr; return 200 "ok\\n"; }',
     "expect": {**OK, "x-client": "203.0.113.7"}},
]
