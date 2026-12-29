import sys, os, re, json, time, socket, ssl, subprocess, signal
sys.path.insert(0, "/perf")
import bench as b, certs, udp
from scenarios import SCENARIOS
from scenarios.shared import *
only = sys.argv[1:]
def named(n): return dict(next(q for q in SCENARIOS if q["name"] == n))
def mk(label, which, **kw): return {**named(which), "label": label, **kw}
S4 = named("static 4k")
L = [
 mk("return, kept alive", "return, 64 connections"),
 mk("return, new connection", "return, a new connection per request, 64 connections"),
 mk("static 4k", "static 4k"),
 mk("static 1m", "static 1m, 64 connections", n=40),
 mk("static 4k, open_file_cache", "static 4k", server=S4["server"] + " open_file_cache max=1000 inactive=60s; open_file_cache_valid 60s;"),
 mk("gzip 64k", "gzip, 64k of text"),
 mk("TLS static 4k, kept alive", "static 4k", listen="ssl", server=CERT + "sendfile on; " + STATIC),
 mk("TLS full handshake", "TLS, full handshakes", close=True),
 mk("TLS static 1m", "TLS, static 1m", n=40),
 mk("HTTP/2, 1 stream", "HTTP/2, one stream on each of 64 connections"),
 mk("HTTP/2, 32 streams", "HTTP/2, 32 streams on each of 8 connections"),
 mk("HTTP/2 static 1m, 8 streams", "HTTP/2, static 1m, 8 streams on each of 8 connections", n=40),
 mk("HTTP/3, 1 stream", "HTTP/3, one stream on each of 64 connections"),
 mk("HTTP/3 static 1m, 8 streams", "HTTP/3, static 1m with quic_gso, 8 streams on each of 8 connections", n=40),
 mk("proxy, kept alive", "proxy, 64 connections, keepalive 64"),
 mk("proxy, not kept alive", "proxy, not kept alive"),
 mk("proxy 1m", "proxy, 1m answer", n=40),
 mk("proxy_cache HIT", "proxy_cache, HIT"),
 mk("fastcgi, kept alive", "fastcgi_pass, 100 bytes, kept alive"),
 mk("stream TCP, kept", "stream, TCP proxy, 64 connections"),
 mk("stream TCP, new connection", "stream, TCP proxy, a new connection per session"),
 mk("stream UDP", "stream, UDP, one datagram each way", udp=True),
]
class C:
    def __init__(s, port, q):
        s.k = socket.create_connection(("127.0.0.1", port), timeout=10)
        s.k.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if q.get("listen") == "ssl":
            c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            s.k = c.wrap_socket(s.k, server_hostname="localhost")
        h = [f"GET {q['path']} HTTP/1.1", "Host: localhost"] + q.get("headers", []) + (["Connection: close"] if q.get("close") else [])
        s.req = ("\r\n".join(h) + "\r\n\r\n").encode(); s.close = q.get("close")
    def go(s):
        s.k.sendall(s.req); d = b""
        while b"\r\n\r\n" not in d:
            x = s.k.recv(65536); assert x, d; d += x
        head, body = d.split(b"\r\n\r\n", 1); assert b" 200 " in head, head
        m = re.search(rb"content-length: (\d+)", head, re.I)
        if m:
            left = int(m[1]) - len(body)
            while left: x = s.k.recv(min(left, 1 << 18)); assert x; left -= len(x)
        else:
            while not body.endswith(b"0\r\n\r\n"): x = s.k.recv(65536); assert x; body += x
        if s.close:
            try: assert s.k.recv(1) == b""
            except ssl.SSLError: pass
            s.k.close()
def h2(port, q, n, c, m):
    cmd = ["h2load", "-t", "1", "-n", str(n), "-c", str(c), "-m", str(m)] + (["--h3"] if q.get("h3") else []) + [f"https://127.0.0.1:{port}{q['path']}"]
    o = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    assert f"{n} succeeded" in o, o[-500:]
class Trace:
    def __init__(s, pid, out, *a):
        s.p = subprocess.Popen(["strace", "-f", "-o", out, *a, "-p", str(pid)], stderr=subprocess.PIPE, text=True)
        l = s.p.stderr.readline(); assert "attached" in l, l
        time.sleep(.15)
    def end(s):
        time.sleep(.15); s.p.send_signal(signal.SIGINT); s.p.wait()
def counts(f):
    r = {}
    for l in open(f):
        w = l.split()
        if len(w) >= 5 and w[0][0].isdigit() and w[-1] != "total": r[w[-1]] = (int(w[3]), int(w[4]) if len(w) > 5 else 0)
    return r
def work(port, q, n, conns):
    if q.get("udp"):
        for i in range(n): udp.probe(port)
    elif q.get("tool") == "h2load": h2(port, q, n, 1 if n < 20 else 2 if q["streams"] > 1 else 4, q["streams"])
    elif q.get("close"):
        for i in range(n): C(port, q).go()
    else:
        for i in range(n): conns[i % len(conns)].go()
certs.make("/work")
P = "/work/backend"
b.write_prefix(P, {"html/4k.bin": 4096, "html/1m.bin": 1 << 20})
be = b.start("nginx", P, b.BACKEND_CONF.format(prefix=P, port=BACKEND, tls=BACKEND_TLS, h2=BACKEND_H2, verified=BACKEND_VERIFIED, work="/work", body="b"*100, headers="", only=b.NGINX_HTTP.format(prefix=P)), [2, 3], "backend")
be.wait()
own = [subprocess.Popen(["python3", "/perf/" + q["backend"][0], *q["backend"][1:]], stdout=subprocess.DEVNULL) for q in L if "backend" in q]
time.sleep(1)
os.sched_setaffinity(0, [2, 3])
for q in L:
    if only and not any(o in q["label"] for o in only): continue
    for name, binary in (("nginx", "nginx"), ("twinx", "/x/twinx")):
        slug = re.sub(r"\W+", "_", q["label"]) + "." + name
        s = None
        try:
            pre = f"/work/{name}"; b.write_prefix(pre, q.get("files", ()))
            s = b.start(binary, pre, b.write_conf(name, q, pre, 1), [1], name); s.wait()
            time.sleep(.5); ks = s.children(); cl = {p: open(f"/proc/{p}/cmdline","rb").read() for p in ks}; kids = [p for p in ks if b"cache" not in cl[p]] if name == "nginx" else [p for p in ks if any("socket" in os.readlink(f"/proc/{p}/fd/{d}") for d in os.listdir(f"/proc/{p}/fd"))]; assert len(kids) == 1, (kids, cl)
            pid = list(kids)[0]
            plain = not (q.get("udp") or q.get("tool") == "h2load" or q.get("close"))
            conns = [C(s.port, q) for _ in range(4)] if plain else []
            n = q.get("n", 200)
            work(s.port, q, 40, conns)
            res = []
            for k in ([n] if not q.get("tool") == "h2load" or q.get("udp") else [n, 3 * n]):
                f = f"/out/{slug}.c{k}"; t = Trace(pid, f, "-c"); work(s.port, q, k, conns); t.end(); res.append((k, counts(f)))
            t = Trace(pid, f"/out/{slug}.one", "-tt", "-yy", "-s", "50"); work(s.port, q, 1, conns); t.end()
            if name == "twinx":
                t = Trace(pid, f"/out/{slug}.k", "-k", "-yy", "-s", "30"); work(s.port, q, 1, conns); t.end()
            if len(res) == 2:
                (a, x), (z, y) = res
                per = {c: ((y.get(c, (0, 0))[0] - x.get(c, (0, 0))[0]) / (z - a), (y.get(c, (0, 0))[1] - x.get(c, (0, 0))[1]) / (z - a)) for c in {*x, *y}}
            else: per = {c: (v[0] / n, v[1] / n) for c, v in res[0][1].items()}
            print(json.dumps({"s": q["label"], "who": name, "total": round(sum(v[0] for v in per.values()), 2), "calls": {c: [round(v[0], 2), round(v[1], 2)] for c, v in sorted(per.items(), key=lambda i: -i[1][0]) if v[0]}}), flush=True)
        except Exception as e:
            print(json.dumps({"s": q["label"], "who": name, "error": repr(e)[:600], "log": s.error_text() if s else ""}), flush=True)
        finally:
            for c in globals().get("conns", []) or []:
                try: c.k.close()
                except OSError: pass
            if s: s.proc.terminate(); s.proc.wait()
