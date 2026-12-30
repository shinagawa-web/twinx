from .shared import CERT, proxied

FASTCGI, UWSGI, GRPC = 8093, 8094, 8193
BACKEND = {"backend": ["app_backends.py", str(FASTCGI), str(UWSGI), str(GRPC), "/work/app_backends"]}
MESSAGE = "\0\0\0\0\x64" + "m" * 100


def fastcgi(more=""):
    """As PHP-FPM is usually passed to, with the parameters nginx is packaged with."""
    return {**BACKEND,
            "http": f"upstream php {{ server 127.0.0.1:{FASTCGI}; keepalive 64; }}",
            "server": "root /srv/www; location / { include /etc/nginx/fastcgi_params; "
                      "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; "
                      f"fastcgi_keep_conn on; fastcgi_pass php;{' ' + more if more else ''} }}"}


ORDER = 110

SCENARIOS = [
    {"feature": "gRPC, without a limit of requests on a connection", "name": "grpc_pass, unary, 8 streams on each of 8 connections", "tool": "h2load",
     "connections": 8, "streams": 8, "post": True, "body": MESSAGE, "path": "/helloworld.Greeter/SayHello",
     "headers": ["Content-Type: application/grpc", "TE: trailers"], "listen": "ssl", **BACKEND,
     "http": f"upstream greeter {{ server 127.0.0.1:{GRPC}; keepalive 64; }}",
     "server": CERT + "http2 on; keepalive_requests 1000000000; location / { grpc_pass grpc://greeter; }",
     "accepts": GRPC,
     "expect": {"status": 200, "length": 100, "version": "2", "content-type": "application/grpc", "grpc-status": "0"}},
    {"feature": "FastCGI", "name": "fastcgi_pass, 100 bytes, kept alive", "path": "/index.php", "primed": True,
     **fastcgi(), "expect": {**proxied(100), "x-requests": "2"}},
    {"feature": "FastCGI", "name": "fastcgi_pass, a page with a session", "path": "/session.php", "primed": True,
     **fastcgi(), "expect": {**proxied(100), "x-requests": "2", "pragma": "no-cache"}},
    {"feature": "FastCGI", "name": "fastcgi_pass, 64k answer", "path": "/64k.php", "primed": True,
     **fastcgi(), "expect": {**proxied(64 << 10), "x-requests": "2"}},
    {"feature": "FastCGI", "name": "fastcgi_cache, HIT", "path": "/index.php", "primed": True,
     **fastcgi("fastcgi_cache C; fastcgi_cache_key $scheme$request_method$host$request_uri; "
               "fastcgi_cache_valid 200 1h; add_header X-Cache-Status $upstream_cache_status;"),
     "before": "fastcgi_cache_path @prefix@/cache levels=1:2 keys_zone=C:10m;",
     "expect": {**proxied(100), "x-requests": "1", "x-cache-status": "HIT"}},
    {"feature": "uwsgi", "name": "uwsgi_pass, 100 bytes", "path": "/app", **BACKEND,
     "http": f"upstream app {{ server 127.0.0.1:{UWSGI}; }}",
     "server": "location / { include /etc/nginx/uwsgi_params; uwsgi_pass app; }",
     "expect": {**proxied(100), "x-answered-by": "uwsgi"}},
]
