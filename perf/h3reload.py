import collections
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/perf")
import bench
import certs
import soak

CASE = sys.argv[1].split("-")[0]
SECONDS, RELOAD = 62, 12
FILES = {"html/static/4k.bin": 4096}


def config(name):
    port = soak.tls_port(bench.PORTS[name])
    quic = "quic reuseport" if CASE  in ("reuseport", "bpf") else "quic"
    body = soak.UNLIMITED + "root @prefix@/html;" + ("keepalive_timeout 5s;" if CASE == "keepalive" else "")
    return {"files": FILES, "server": body, "http":
            f"server {{ listen 127.0.0.1:{port} ssl; listen 127.0.0.1:{port} {quic}; http2 on; http3 on; {soak.CERT}{body} }}"}


def target(name):
    return f"https://127.0.0.1:{soak.tls_port(bench.PORTS[name])}/static/4k.bin"


def command(name, connections, streams, duration, rate, log):
    return ["h2load", "-t", "1", "-c", str(connections), "-m", str(streams), "-D", str(duration), "--rps", str(rate),
            f"--log-file={log}", "--h3", target(name)]


def loads(name, begun, runs):
    n = 0
    while time.monotonic() < begun + SECONDS - 2:
        log = f"{bench.WORK}/{name}-{n}.log"
        cmd = command(name, 8, 4, 2, 50, log)
        if CASE == "killed":
            cmd = ["timeout", "-s", "KILL", "3"] + cmd
        at = time.monotonic() - begun
        r = subprocess.run(cmd, capture_output=True, text=True)
        rows = [line.split() for line in open(log)] if os.path.exists(log) else []
        counts = re.search(r"requests: (.*)", r.stdout)
        runs.append({"begin": round(at, 2), "took": round(time.monotonic() - begun - at, 2), "code": r.returncode,
                     "answers": sum(x[1] == "200" for x in rows), "requests": counts[1] if counts else None,
                     "output": r.stdout[-900:] if at > RELOAD - 3 and at < RELOAD + 6 else ""})
        n += 1


def held(name, begun, wall, runs):
    log = f"{bench.WORK}/{name}-held.log"
    at = time.monotonic() - begun
    r = subprocess.run(command(name, 8 if CASE == "held8" else 1, 1, SECONDS - 4, 50 if CASE == "held8" else 5, log), capture_output=True, text=True)
    seconds = collections.Counter(int(int(line.split()[0]) / 1e6 - wall) for line in open(log) if line.split()[1] == "200")
    runs.append({"held": True, "begin": round(at, 2), "took": round(time.monotonic() - begun - at, 2),
                 "answers_by_second": dict(sorted(seconds.items())), "output": r.stdout[-900:]})


def fresh(name, begun, at, probes):
    r = subprocess.run(["curl", "-sSk", "--http3-only", "--max-time", "8", "-o", "/dev/null", "-w",
                        "%{http_code} %{time_appconnect} %{time_total}", target(name)], capture_output=True, text=True)
    code, connect, total = r.stdout.split()
    probes.append({"at": round(at, 1), "status": int(code), "connect": float(connect), "total": float(total), "exit": r.returncode})


def udp():
    with open("/proc/net/snmp") as f:
        rows = [line.split() for line in f if line.startswith("Udp:")]
    return dict(zip(rows[0][1:], map(int, rows[1][1:])))


def main():
    mine = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, mine[2:4])
    certs.make(bench.WORK)
    main_before = bench.MAIN
    if CASE == "bpf":
        bench.MAIN = "user root;\nquic_bpf on;\n" + main_before
    if CASE == "shutdown":
        bench.MAIN = "worker_shutdown_timeout 2s;\n" + main_before
    servers = {}
    binaries = {"nginx": "/usr/sbin/nginx", "twinx": "/twinx/twinx"}
    print(CASE, subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr.strip(),
          subprocess.run([binaries["twinx"], "-v"], capture_output=True, text=True))
    result = {}
    try:
        for i, name in enumerate(soak.NAMES):
            prefix, q = f"{bench.WORK}/{name}", config(name)
            bench.write_prefix(prefix, FILES)
            servers[name] = bench.start(binaries[name], prefix, bench.write_conf(name, q, prefix, 1), [mine[i]], name)
            servers[name].wait()
        time.sleep(1)
        begun, wall, threads = time.monotonic(), time.time(), []
        for name in soak.NAMES:
            result[name] = {"runs": [], "probes": [], "workers": []}
            if CASE in ("held", "held8"):
                threads.append(threading.Thread(target=held, args=(name, begun, wall, result[name]["runs"])))
            elif CASE != "idle":
                threads.append(threading.Thread(target=loads, args=(name, begun, result[name]["runs"])))
        for t in threads:
            t.start()
        before = udp()
        for n in range(1, SECONDS * 2):
            time.sleep(max(0, begun + n / 2 - time.monotonic()))
            if n == RELOAD * 2:
                old = {name: set(s.children()) for name, s in servers.items()}
                for s in servers.values():
                    os.kill(s.proc.pid, signal.SIGHUP)
            if CASE == "kill" and n == RELOAD * 2 + 16:
                for name, s in servers.items():
                    for pid in old[name] & set(s.children()):
                        print("killed the old worker", name, pid)
                        os.kill(pid, signal.SIGKILL)
            for name, s in servers.items():
                if n < (SECONDS - 9) * 2:
                    t = threading.Thread(target=fresh, args=(name, begun, n / 2, result[name]["probes"]))
                    t.start()
                    threads.append(t)
                if n % 2 == 0:
                    result[name]["workers"].append(sorted(s.children()))
        for t in threads:
            t.join()
        result["udp"] = {k: v - before[k] for k, v in udp().items()}
    finally:
        for name, s in servers.items():
            print(name, "log:", s.error_text())
            s.stop()
    for name in soak.NAMES:
        r = result[name]
        print(f"== {CASE} {name}")
        for run in r["runs"]:
            print({k: v for k, v in run.items() if k != "output"})
        for low, high in ((0, 12), (12, 22), (22, 32), (32, 42), (42, 53)):
            some = [p for p in r["probes"] if low <= p["at"] < high]
            good = sorted(p["total"] for p in some if p["status"] == 200)
            print(f"new connections {low}-{high} s: {len(good)} of {len(some)} answered; over 0.1 s: {sum(x > .1 for x in good)};",
                  f"median {good[len(good) // 2] if good else None}, slowest {good[-1] if good else None}, exits {collections.Counter(p['exit'] for p in some)}")
        last = None
        for i, w in enumerate(r["workers"], 1):
            if w != last:
                print(f"workers from {i} s: {w}")
            last = w
    print("udp", result["udp"])
    with open("/results/h3.json", "w") as f:
        json.dump(result, f)


main()
