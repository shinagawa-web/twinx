import glob
import json
import os
import subprocess
import sys
import threading
import time

here = os.path.dirname(os.path.abspath(__file__))
CONF = 'worker_processes 1; daemon off; error_log logs/error.log; pid nginx.pid;\nevents { worker_connections 4096; }\nhttp { access_log off; server { listen 127.0.0.1:18200; location = /return { return 200 "ok\\n"; } } }\n'


def waited(pids):
    ran = wait = 0
    for pid in pids:
        for path in glob.glob(f"/proc/{pid}/task/*/schedstat"):
            try:
                a, b, _ = open(path).read().split()
                ran, wait = ran + int(a), wait + int(b)
            except OSError:
                pass
    return ran, wait


def children(pid):
    out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    return [str(pid)] + out


def soft():
    return [p.split("/")[2] for p in glob.glob("/proc/[0-9]*/comm") if open(p).read().startswith("ksoftirqd")]


def main():
    seconds, rounds = int(sys.argv[1]), int(sys.argv[2])
    for _ in range(rounds):
        for cpus, threads in (("1,2,3", 3), ("1,2", 3)):
            for name, binary in (s.split("=", 1) for s in sys.argv[3:]):
                d = f"/dev/shm/sched-{os.getpid()}"
                os.makedirs(d + "/logs", exist_ok=True)
                os.makedirs(d + "/conf", exist_ok=True)
                open(d + "/conf/nginx.conf", "w").write(CONF)
                server = subprocess.Popen(["taskset", "-c", "0", binary, "-p", d + "/", "-c", "conf/nginx.conf", "-e", "logs/error.log"])
                time.sleep(0.5)
                load = subprocess.Popen(["taskset", "-c", cpus, "wrk", "-t", str(threads), "-c", "64", "-d", str(seconds), "-s", here + "/../lib/report.lua", "-H", "Connection: close", "http://127.0.0.1:18200/return"],
                                        stdout=subprocess.PIPE, text=True, env={**os.environ, "WRK_CONNECTIONS": "64"})
                time.sleep(0.3)
                pids, ks = children(server.pid), soft()
                a, l, k = waited(pids), waited([load.pid]), waited(ks)
                time.sleep(seconds - 0.8)
                a2, l2, k2 = waited(pids), waited([load.pid]), waited(ks)
                r = json.loads(load.communicate()[0].strip().splitlines()[-1])
                server.terminate()
                server.wait()
                w = (seconds - 0.8) * 1e9
                print(f"{name} wrk -t{threads} on {cpus}: {r['requests'] / r['duration_us'] * 1e6:.0f} rps, p50 {r['p50_us'] / 1000}, p99 {r['p99_us'] / 1000}, uncorrected {(r['p99_uncorrected_us'] or 0) / 1000}, "
                      f"server ran {(a2[0] - a[0]) / w:.0%} waited {(a2[1] - a[1]) / w:.1%}, load ran {(l2[0] - l[0]) / w:.0%} waited {(l2[1] - l[1]) / w:.1%}, ksoftirqd ran {(k2[0] - k[0]) / w:.1%}", flush=True)


main()
