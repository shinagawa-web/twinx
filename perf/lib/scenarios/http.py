from .shared import ANY, OK, RETURN, SLOW

ORDER = 10

SCENARIOS = [
    {"feature": "connections", "name": "return, 64 connections", "path": "/return",
     "server": RETURN, "expect": OK},
    {"feature": "connections", "name": "return, 1000 connections", "rounds": 9, "path": "/return", "connections": 1000,
     "server": RETURN, "expect": OK},
    {"feature": "connections", "name": "return, a new connection per request, 64 connections, deferred", "listen": "deferred", "path": "/return",
     "close": True, "server": RETURN, "expect": {**OK, "connection": "close"}},
    {"feature": "connections", "name": "return, a new connection per request, 64 connections", "path": "/return",
     "close": True, "server": RETURN, "expect": {**OK, "connection": "close"}},
    {"feature": "connections", "name": f"return, 64 connections, beside {SLOW} slow clients", "kind": "slow",
     "path": "/return", "server": RETURN, "expect": OK},
    {"feature": "configuration", "name": "regex location, rewrite and variables", "path": "/re/12/abc",
     "server": r"location ~ ^/re/(\d+)/([a-z]+)$ { set $a $1; rewrite ^/re/(\d+)/(.*)$ /rw?x=$1 last; } "
               r'location = /rw { add_header X-A "$host-$a-$arg_x"; return 200 "$uri $args $remote_addr\n"; }',
     "expect": {"status": 200, "length": ANY, "x-a": "127.0.0.1-12-12"}},
    {"feature": "configuration", "name": "one of 200 locations", "path": "/loc150/x",
     "server": " ".join(f'location /loc{i}/ {{ return 200 "ok {i}\\n"; }}' for i in range(200)),
     "expect": {"status": 200, "length": len("ok 150\n")}},
    {"feature": "configuration", "name": "one of 1000 server names", "path": "/", "headers": ["Host: s750.test"],
     "server": 'return 200 "ok\\n";',
     "before": "server_names_hash_max_size 4096;",
     "http": " ".join(f'server {{ listen 127.0.0.1:@port@; server_name s{i}.test; return 200 "ok {i}\\n"; }}'
                      for i in range(1000)),
     "expect": {"status": 200, "length": len("ok 750\n")}},
    {"feature": "logging", "name": "return, access_log on", "path": "/return",
     "server": "access_log @prefix@/logs/access.log; " + RETURN, "log": "logs/access.log", "expect": OK},
]
