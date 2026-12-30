import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

import numpy as np

REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib/report.lua")
SAMPLE = np.dtype([("due", "u8"), ("start", "u8"), ("up", "u8"), ("first", "u8"), ("end", "u8"), ("port", "u2"), ("pad", "V6")])
EVENT = np.dtype([("at", "u8"), ("port", "u2"), ("kind", "u2"), ("n", "u4")])
ACCEPT, READ, WRITE, CLOSE, NOTHING, WAIT = range(1, 7)
CONF = """worker_processes 1; daemon off; error_log logs/error.log; pid nginx.pid;
events { worker_connections 4096; }
http { access_log off; server { listen 127.0.0.1:%d; location = /return { return 200 "ok\\n"; } } }
"""


def spread(ns):
    return "/".join(f"{np.percentile(ns, p) / 1e6:.2f}" for p in (50, 90, 99, 99.9)) if len(ns) else "-"


class Server:
    def __init__(self, binary, port, cpu, seen=None):
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o755)
        os.makedirs(self.dir + "/logs")
        os.makedirs(self.dir + "/conf")
        with open(self.dir + "/conf/nginx.conf", "w") as f:
            f.write(CONF % port)
        env = dict(os.environ)
        if seen:
            open(seen, "w").close()
            os.chmod(seen, 0o666)
            env.update(LD_PRELOAD=os.environ["SEEN_SO"], SEEN=seen)
        self.proc = subprocess.Popen(["taskset", "-c", str(cpu), binary, "-p", self.dir + "/", "-c", "conf/nginx.conf", "-e", "logs/error.log"], env=env)
        for _ in range(200):
            if subprocess.run(["curl", "-s", "-o", "/dev/null", f"http://127.0.0.1:{port}/return"]).returncode == 0:
                return
            time.sleep(0.02)
        sys.exit("no answer from " + binary)

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait()


def server_side(seen, d):
    raw = np.memmap(seen, dtype=EVENT, mode="r")
    used = int(raw[0]["at"])
    ev = np.array(raw[1:min(used, len(raw) - 2) + 1])
    ev = ev[(ev["at"] >= d["start"].min()) & (ev["at"] <= d["end"].max())]
    conns = np.sort(ev[np.isin(ev["kind"], (ACCEPT, READ, WRITE, CLOSE))], order="at", kind="stable")
    opened, seen_at = {}, []
    run, runs = 0, []
    for at, port, kind, _ in conns.tolist():
        if kind == ACCEPT:
            opened[port] = [at, 0, 0]
            run += 1
        else:
            if run:
                runs.append(run)
                run = 0
            o = opened.get(port)
            if o and kind == READ and not o[1]:
                o[1] = at
            elif o and kind == WRITE and not o[2]:
                o[2] = at
                seen_at.append((port, *o))
    s = np.array(seen_at, dtype=np.int64)
    c = np.array([d["port"].astype("i8"), d["start"].astype("i8"), d["up"].astype("i8"), d["first"].astype("i8"), d["end"].astype("i8")]).T
    c = c[np.lexsort((c[:, 1], c[:, 0]))]
    s = s[np.lexsort((s[:, 1], s[:, 0]))]
    ck, sk = (c[:, 0] << 47) + (c[:, 1] - d["start"].min().astype("i8")), (s[:, 0] << 47) + (s[:, 1] - d["start"].min().astype("i8"))
    at = np.searchsorted(sk, ck)
    ok = at < len(sk)
    c, m = c[ok], s[at[ok]]
    ok = (m[:, 0] == c[:, 0]) & (m[:, 1] < c[:, 4])
    c, m = c[ok], m[ok]
    total = c[:, 4] - c[:, 1]
    parts = {"accept queue (up to accept4)": m[:, 1] - c[:, 2], "accept4 to read": np.where(m[:, 2] > 0, m[:, 2], m[:, 3]) - m[:, 1],
             "read to write": m[:, 3] - np.where(m[:, 2] > 0, m[:, 2], m[:, 3]), "write to first byte seen": c[:, 3] - m[:, 3]}
    slow = total >= np.percentile(total, 99)
    print(f"    matched {len(c)} of {len(d)}; accepts in a row: p50/p90/p99/max " + "/".join(f"{np.percentile(runs, p):.0f}" for p in (50, 90, 99, 100)))
    for name, ns in parts.items():
        print(f"    {name}: {spread(ns)}; mean of all {ns.mean() / 1e6:.2f}, mean of the slowest 1% {ns[slow].mean() / 1e6:.2f}")
    order = np.argsort(m[:, 1])
    late = np.maximum.accumulate(c[order, 2]) - c[order, 2]
    print(f"    accepted after one that connected later: {np.mean(late > 0) * 100:.1f}%, by {spread(late[late > 0])} ms")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("servers", nargs="+", help="name=binary")
    p.add_argument("--conns", default="64")
    p.add_argument("--rates", default="0")
    p.add_argument("--seconds", type=float, default=3)
    p.add_argument("--rounds", type=int, default=1)
    p.add_argument("--cpu", type=int, default=0)
    p.add_argument("--load", default="1,2,3")
    p.add_argument("--wrk", action="store_true")
    p.add_argument("--seen", action="store_true")
    a = p.parse_args()
    servers = [s.split("=", 1) for s in a.servers]
    print("times in ms, p50/p90/p99/p99.9")
    for conns in a.conns.split(","):
        for rate in a.rates.split(","):
            for _ in range(a.rounds):
                for i, (name, binary) in enumerate(servers):
                    port, seen = 18100 + i, f"/dev/shm/seen-{name}" if a.seen else None
                    server = Server(binary, port, a.cpu, seen)
                    if a.wrk:
                        out = subprocess.run(["taskset", "-c", a.load, "wrk", "-t", str(len(a.load.split(","))), "-c", conns, "-d", str(int(a.seconds)), "--timeout", "5s", "-s", REPORT,
                                              "-H", "Connection: close", f"http://127.0.0.1:{port}/return"], capture_output=True, text=True, env={**os.environ, "WRK_CONNECTIONS": conns}).stdout
                        got = json.loads(out.strip().splitlines()[-1])
                        print(f"wrk {name} c={conns}: {got}", flush=True)
                    else:
                        out = subprocess.run([os.environ["LOAD"], str(port), conns, str(a.seconds), rate, "/dev/shm/samples"] + a.load.split(","), capture_output=True, text=True).stdout.split()
                        d = np.fromfile("/dev/shm/samples", dtype=SAMPLE)
                        v = {k: d[k].astype("i8") for k in SAMPLE.names[:5]}
                        print(f"{name} c={conns} rate={rate}: {out[0]} rps, errors {out[1]}; all {spread(v['end'] - v['due'])}; connect {spread(v['up'] - v['start'])}; "
                              f"first byte {spread(v['first'] - v['up'])}; close {spread(v['end'] - v['first'])}", flush=True)
                        if seen:
                            server_side(seen, d)
                    server.stop()
                    if seen:
                        os.unlink(seen)


main()
