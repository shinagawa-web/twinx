from .shared import CERT, OK, RETURN, STATIC, proxied

ORDER = 116

KERNEL = " sendfile on; ssl_conf_command Options KTLS;"


def files(size):
    return {"path": f"/static/{size >> 10}k.bin", "server": CERT + STATIC, "files": {f"html/static/{size >> 10}k.bin": size},
            "expect": proxied(size)}


KINDS = {
    "return": {"path": "/return", "server": CERT + RETURN, "expect": OK},
    "file of 4k": files(4 << 10),
    "file of 64k": files(64 << 10),
    "file of 128k": files(128 << 10),
    "file of 256k": files(256 << 10),
    "file of 512k": files(512 << 10),
    "file of 1024k": files(1 << 20),
    "return after a file of 1024k": {**files(1 << 20), "first": "/static/1024k.bin", "path": "/return", "server": CERT + RETURN + STATIC, "expect": OK},
    "a new connection for each request": {"path": "/return", "close": True, "server": CERT + RETURN, "expect": {**OK, "connection": "close"}},
}
SCENARIOS = [
    {"feature": "kernel TLS", "name": f"{kind} over TLS {way}", "listen": "ssl", **what, "server": what["server"] + (KERNEL if way == "in the kernel" else " sendfile on;")}
    for kind, what in KINDS.items() for way in ("in the server", "in the kernel")
]
