from .shared import HEADERS, OK, RETURN, STATIC, proxied

ORDER = 20

SCENARIOS = [
    {"feature": "configuration", "name": "one of 50 regex locations", "path": "/r49/x",
     "server": " ".join(f'location ~ ^/r{i}/ {{ return 200 "ok {i}\\n"; }}' for i in range(50)),
     "expect": {"status": 200, "length": len("ok 49\n")}},
    {"feature": "configuration", "name": "one of 50 wildcard and 50 regex server names", "path": "/",
     "headers": ["Host: a49.r.test"], "server": 'return 200 "ok\\n";',
     "http": " ".join(f'server {{ listen 127.0.0.1:@port@; server_name *.w{i}.test; return 200 "w {i}\\n"; }} '
                      f'server {{ listen 127.0.0.1:@port@; server_name ~^a{i}\\.r\\.test$; return 200 "r {i}\\n"; }}'
                      for i in range(50)),
     "expect": {"status": 200, "length": len("r 49\n")}},
    {"feature": "configuration", "name": "error_page, to an internal redirect", "path": "/none",
     "server": "location = /none { error_page 404 =200 /out; return 404; } "
               'location = /out { return 200 "ok\\n"; }', "expect": OK},
    {"feature": "headers", "name": "return, 18 headers and a 1 KB cookie", "path": "/return", "headers": HEADERS,
     "server": RETURN, "expect": OK},
    {"feature": "logging", "name": "return, access_log to a path with a variable", "path": "/return",
     "server": "root @prefix@/html; access_log @prefix@/logs/access-$server_port.log; " + RETURN,
     "files": {"html/x": 1},
     "log": "logs/access-@port@.log", "expect": OK},
    {"feature": "logging", "name": "return, access_log with a log_format of 12 variables", "path": "/return",
     "before": "log_format long '$remote_addr $remote_user [$time_local] \"$request\" $status $body_bytes_sent "
             "\"$http_referer\" \"$http_user_agent\" $request_time $upstream_addr $request_length $server_port';",
     "server": "access_log @prefix@/logs/access.log long; " + RETURN, "log": "logs/access.log", "expect": OK},
    {"feature": "static files", "name": "index, alias, if and expires", "path": "/a/d/",
     "server": "location /a/ { alias @prefix@/html/; index none.html i.html; expires 1h; "
               'if ($request_method = POST) { return 405; } }',
     "files": {"html/d/i.html": 4096}, "expect": {**proxied(4096), "cache-control": "max-age=3600"}},
    {"feature": "static files", "name": "static 1m with sendfile", "path": "/static/1m.bin",
     "server": "sendfile on; " + STATIC, "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "headers", "name": "return, add_header of the server and the location, add_header_inherit merge",
     "path": "/return", "server": "add_header X-S s; location = /return { add_header_inherit merge; "
                                  'add_header X-L l; return 200 "ok\\n"; }',
     "expect": {**OK, "x-s": "s", "x-l": "l"}},
]
