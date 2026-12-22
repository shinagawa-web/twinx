from .access import FILE, POOL, networks, with_middle
from .shared import BACKEND, OK, STATIC, proxied

ORDER = 200

NEW = "/new/page-50000"
OLD = {"path": "/old/page-50000", "connections": 64, "rounds": 3, "seconds": 2}
SMALL = {"connections": 64, "rounds": 3, "seconds": 2}
XFF = {"headers": ["X-Forwarded-For: 203.0.113.7, 10.0.0.5"]}
HASH = "map_hash_max_size 65536; map_hash_bucket_size 128; "
VALUE = 'location / { add_header X-Moved $moved; return 200 "ok\\n"; }'
CLIENT = 'location / { add_header X-Client $remote_addr; return 200 "ok\\n"; }'


def keys(n):
    return with_middle([f"/old/page-{10000 + i} /new/page-{10000 + i};" for i in range(n)], f"/old/page-50000 {NEW};")


def nets(n):
    return "default none; " + with_middle([f"{net} /new/page-{10000 + i};" for i, net in enumerate(networks(n))], f"127.0.0.0/24 {NEW};")


def rules(n):
    return with_middle([f"deny {net};" for net in networks(n - 1)] + ["deny all;"], "allow 127.0.0.1;")


def trusted(n):
    return with_middle([f"set_real_ip_from 192.168.{i // 256}.{i % 256};" for i in range(n)], "set_real_ip_from 127.0.0.1; set_real_ip_from 10.0.0.0/8;")


REAL = " real_ip_header X-Forwarded-For; real_ip_recursive on; "

SCENARIOS = [
    {**OLD, "feature": "parts", "name": "parts return and a variable", "stacks": True,
     "server": 'location / { add_header X-Moved $uri; return 200 "ok\\n"; }', "expect": {**OK, "x-moved": "/old/page-50000"}},
    *[{**OLD, "feature": "parts", "name": f"parts map {n}", "stacks": n == 1000, "before": f"{HASH}map $uri $moved {{ {keys(n)} }}",
       "server": VALUE, "expect": {**OK, "x-moved": NEW}, "others": ["/old/page-99999"]} for n in (10, 1000, 10000)],
    *[{**OLD, "feature": "parts", "name": f"parts geo {n}", "stacks": n == 1000, "before": f"geo $moved {{ {nets(n)} }}",
       "server": VALUE, "expect": {**OK, "x-moved": NEW}} for n in (10, 1000, 10000)],
    {**SMALL, **XFF, "feature": "parts", "name": "parts return and the address", "path": "/return",
     "server": CLIENT, "expect": {**OK, "x-client": "127.0.0.1"}},
    {**SMALL, **XFF, "feature": "parts", "name": "parts real_ip 2", "path": "/return", "stacks": True,
     "server": "set_real_ip_from 127.0.0.1; set_real_ip_from 10.0.0.0/8;" + REAL + CLIENT, "expect": {**OK, "x-client": "203.0.113.7"}},
    {**SMALL, **XFF, "feature": "parts", "name": "parts real_ip 1000", "path": "/return",
     "server": trusted(1000) + REAL + CLIENT, "expect": {**OK, "x-client": "203.0.113.7"}},
    {**SMALL, "feature": "parts", "name": "parts static 4k", "path": "/static/4k.bin",
     "server": "sendfile on; " + STATIC, "files": FILE, "expect": proxied(4096)},
    *[{**SMALL, "feature": "parts", "name": f"parts rules {n}", "path": "/static/4k.bin", "stacks": n == 1000,
       "server": rules(n) + " sendfile on; " + STATIC, "files": FILE, "expect": proxied(4096)} for n in (10, 1000, 10000)],
    {**SMALL, "feature": "parts", "name": "parts proxy", "path": "/proxy", "http": POOL, "stacks": True,
     "server": "location / { add_header X-Checked fixed; proxy_pass http://backend; }",
     "accepts": BACKEND, "expect": {**proxied(100), "x-checked": "fixed"}},
    {**SMALL, "feature": "parts", "name": "parts auth_request 204", "path": "/proxy", "http": POOL, "stacks": True,
     "server": "location / { auth_request /auth; add_header X-Checked fixed; proxy_pass http://backend; } "
               "location = /auth { internal; return 204; }",
     "accepts": BACKEND, "expect": {**proxied(100), "x-checked": "fixed"}},
    {**SMALL, "feature": "parts", "name": "parts auth_request proxied", "path": "/proxy", "http": POOL, "stacks": True,
     "server": "location / { auth_request /auth; auth_request_set $checked $upstream_http_vary; "
               "add_header X-Checked $checked; proxy_pass http://backend; } "
               "location = /auth { internal; proxy_pass http://backend/vary; proxy_method HEAD; proxy_pass_request_body off; "
               'proxy_set_header Content-Length ""; proxy_set_header X-Original-URI $request_uri; }',
     "accepts": BACKEND, "expect": {**proxied(100), "x-checked": "Accept-Language"}},
]
