import os

from .shared import CERT, STATIC, proxied

ORDER = 71
AES128 = "ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256; "
ONE_MB = {"feature": "TLS", "path": "/static/1m.bin", "listen": "ssl", "files": {"html/static/1m.bin": 1 << 20}, "expect": proxied(1 << 20)}
WAYS = [("buffered-1-256", "buffered-2-256"), ("buffered-4-256", "buffered-8-256"), ("buffered-16-256", "buffered-4-128"),
        ("unbuffered-4-256", "inplace-4-256"), ("inplace-16-256", "inplace-16-128")]

SCENARIOS = [
    {**ONE_MB, "name": "real, AES-256", "server": CERT + STATIC},
    {**ONE_MB, "name": "real, AES-128", "server": CERT + AES128 + STATIC},
] + [{**ONE_MB, "name": f"way, {a}, {b}", "server": f"# base={a}\n# twinx={b}\n" + CERT + STATIC} for a, b in (w[::-1] if os.environ["ROUND"] in ("2", "4") else w for w in WAYS)]
