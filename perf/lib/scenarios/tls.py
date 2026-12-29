from .shared import CERT, EC, OK, RETURN, STATIC, proxied

ORDER = 70

SCENARIOS = [
    {"feature": "TLS", "name": "TLS, return, 64 connections", "path": "/return", "listen": "ssl",
     "server": CERT + RETURN, "expect": OK},
    {"feature": "TLS", "name": "TLS, full handshakes", "tool": "s_time", "path": "/return", "listen": "ssl",
     "server": CERT + RETURN, "expect": OK},
    {"feature": "TLS", "name": "TLS, resumed handshakes", "tool": "s_time", "resumed": True, "path": "/return",
     "listen": "ssl", "server": CERT + RETURN, "expect": OK},
    {"feature": "TLS", "name": "TLS, static 1m", "path": "/static/1m.bin", "listen": "ssl",
     "server": CERT + STATIC, "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "TLS", "name": "TLS, static 1m, kernel TLS", "path": "/static/1m.bin", "listen": "ssl",
     "server": CERT + STATIC + " sendfile on; ssl_conf_command Options KTLS;", "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "TLS", "name": "TLS, static 1m, AES-128", "path": "/static/1m.bin", "listen": "ssl",
     "server": CERT + STATIC + " ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;", "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "TLS", "name": "TLS, static 1m, kernel TLS, AES-128", "path": "/static/1m.bin", "listen": "ssl",
     "server": CERT + STATIC + " sendfile on; ssl_conf_command Options KTLS; ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;", "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)},
    {"feature": "TLS", "name": "TLS, full handshakes, ECDSA", "tool": "s_time", "path": "/return", "listen": "ssl",
     "server": EC + RETURN, "expect": OK},
    {"feature": "TLS", "name": "TLS, full handshakes with a client certificate, its chain and a CRL",
     "tool": "s_time", "cert": "client", "path": "/return", "listen": "ssl",
     "server": CERT + "ssl_client_certificate /work/clients.pem; ssl_crl /work/clients.crl; ssl_verify_depth 2; "
               "ssl_verify_client on; "
               'location = /return { '
                 'add_header X-Verify $ssl_client_verify; return 200 "ok\\n"; }',
     "expect": {**OK, "x-verify": "SUCCESS"}},
    {"feature": "TLS", "name": "TLS 1.2, resumed handshakes by session", "tool": "s_time", "resumed": True,
     "path": "/return", "listen": "ssl",
     "server": CERT + "ssl_protocols TLSv1.2; ssl_session_tickets off; ssl_session_cache shared:S:10m; " + RETURN,
     "expect": OK},
    {"feature": "TLS", "name": "TLS, full handshakes, the certificate named by a variable", "path": "/return",
     "close": True, "host": "localhost", "listen": "ssl",
     "server": "ssl_certificate /work/$ssl_server_name.crt; ssl_certificate_key /work/$ssl_server_name.key; "
               "ssl_certificate_cache max=100; ssl_session_tickets off; "
               "ssl_session_cache off; " + RETURN,
     "expect": {**OK, "connection": "close"}},
]
