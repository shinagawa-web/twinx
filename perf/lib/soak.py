import argparse
import asyncio
import collections
import http.client
import json
import os
import re
import signal
import ssl
import statistics
import subprocess
import sys
import threading
import time

import bench
import certs
from scenarios import BACKEND, BACKEND_H2, BACKEND_TLS, BACKEND_VERIFIED, POST_SIZE, TEXT
from scenarios.shared import CERT, UNLIMITED

WORK = bench.WORK
NAMES = ("nginx", "twinx")
LIMIT = 5
SEGMENT = 2
FULL_CPU = 95
STATUS = "location = /_status { stub_status; }\n"
FILES = {"html/static/4k.bin": 4096, "html/static/64k.txt": TEXT}
LOCATIONS = """
root @prefix@/html;
location /static/ { }
location = /static/64k.txt { default_type text/plain; types { } gzip on; gzip_types text/plain; }
location = /proxy { proxy_pass http://backend/; }
location = /big { proxy_pass http://backend/1m.bin; }
location = /upload { proxy_pass http://backend/upload; }
location = /cache { proxy_pass http://backend/4k.bin; proxy_cache C; proxy_cache_key $args; proxy_cache_valid 200 10s;
    add_header X-Cache-Status $upstream_cache_status; }
"""
GZIP = ["Accept-Encoding: gzip"]
STEADY = {
    "static 4k": {"path": "/static/4k.bin", "rate": 2000, "length": 4096},
    "gzip 64k": {"path": "/static/64k.txt", "rate": 160, "headers": GZIP, "length": None},
    "proxy": {"path": "/proxy", "rate": 1000, "length": 100},
    "HTTP/2 static 4k": {"path": "/static/4k.bin", "rate": 1000, "tls": True, "tool": "h2load", "length": 4096},
    "HTTP/3 static 4k": {"path": "/static/4k.bin", "rate": 400, "tls": True, "tool": "h2load", "h3": True, "length": 4096},
}
CHURN = {
    "new connection": {"path": "/static/4k.bin", "rate": 100, "length": 4096},
    "full TLS handshake": {"path": "/static/4k.bin", "rate": 40, "tls": True, "length": 4096},
    "cache, changing keys": {"path": "/cache?0", "rate": 200, "length": 4096},
    "upload 64k": {"path": "/upload", "rate": 20, "post": True, "length": 100},
    "client leaves in the answer": {"path": "/big", "rate": 10, "length": 1 << 20, "leaves": True},
    "client leaves in the upload": {"path": "/upload", "rate": 10, "post": True, "length": 100, "leaves": True},
}
FULL = {
    "full-static": {"path": "/static/4k.bin", "length": 4096, "connections": 64},
    "full-proxy": {"path": "/proxy", "length": 100, "connections": 128},
    "full-h2": {"path": "/static/4k.bin", "tls": True, "tool": "h2load", "length": 4096, "connections": 16, "streams": 16},
}


def tls_port(port):
    return port + 100


def port_of(name, k):
    return tls_port(bench.PORTS[name]) if k.get("tls") else bench.PORTS[name]


def scenario(name, full):
    tls = tls_port(bench.PORTS[name])
    return {"files": FILES, "server": UNLIMITED + LOCATIONS + (STATUS if full else ""),
            "before": "proxy_cache_path @prefix@/cache levels=1:2 keys_zone=C:256k max_size=12m inactive=30s;",
            "http": f"upstream backend {{ server 127.0.0.1:{BACKEND}; {'keepalive 256; ' + UNLIMITED if full else 'keepalive 64; '}}} server {{ listen 127.0.0.1:{tls} ssl; "
                    f"listen 127.0.0.1:{tls} quic; http2 on; http3 on; {CERT}{UNLIMITED}{LOCATIONS} }}"}


def check_answers(kinds):
    for kind, k in kinds.items():
        version = "3" if k.get("h3") else "2" if k.get("tool") else "1.1"
        fields = ["status", "length", "version"] if k["length"] is not None else ["status", "content-encoding", "version"]
        q = {**k, "https": k.get("tls"), "expect": fields}
        got = {n: bench.answer(port_of(n, k), q) for n in NAMES}
        want = {"status": 200, "version": version,
                **({"length": k["length"]} if k["length"] is not None else {"content-encoding": "gzip"})}
        for n in NAMES:
            if got[n] != want:
                raise SystemExit(f"{kind}: {n} answered {got[n]}, not {want}")


def log_of(name, kind):
    return f"{WORK}/{name}-{re.sub('[^a-z0-9]+', '-', kind.lower())}.log"


def h2load(name, kind, k, seconds, segment, cpu, totals, unanswered, failures, answered=None):
    full = "rate" not in k
    connections, streams = (k["connections"], k.get("streams", 1)) if full else (8, 4) if k.get("tool") else (16, 1)
    deadline = time.monotonic() + seconds
    while (left := round(deadline - time.monotonic())) >= 1:
        cmd = ["taskset", "-c", bench.cpu_list(cpu), "h2load", "-t", "1", "-c", str(connections), "-m", str(streams),
               "-D", str(min(left, segment))]
        cmd += [] if full else ["--rps", str(k["rate"] / connections), f"--log-file={log_of(name, kind)}"]
        cmd += [] if k.get("tool") else ["--h1"]
        cmd += ["--h3"] if k.get("h3") else []
        for h in k.get("headers", []):
            cmd += ["-H", h]
        q = {**k, "https": k.get("tls")}
        try:
            r = subprocess.run(cmd + [bench.url(port_of(name, k), q)], capture_output=True, text=True, timeout=seconds + 60)
        except subprocess.TimeoutExpired:
            failures.append(f"{name}, {kind}: h2load did not finish")
            return
        counts = re.search(r"requests: .*?(\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", r.stdout)
        if r.returncode or not counts or "finished in" not in r.stdout:
            failures.append(f"{name}, {kind}: h2load failed: {(r.stdout + r.stderr).strip()[-300:]}")
            return
        started, done, succeeded, failed, errored, timeouts = map(int, counts.groups())
        totals[name, kind] += max(failed, errored, timeouts)
        unanswered[name, kind] += max(0, started - done)
        if full:
            answered[name] += done
            totals[name, kind] = max(totals[name, kind], done - succeeded)
            if totals[name, kind]:
                failures.append(f"{name}, {kind}: {totals[name, kind]} requests failed")
            return


async def respond(reader):
    head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").lower()
    length = int(re.search(r"content-length: (\d+)", head)[1])
    cache = re.search(r"x-cache-status: (\w+)", head)
    return int(head.split()[1]), length, cache[1] if cache else "-", "connection: close" in head


async def clients(name, seconds):
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    idle, body, running = [], b"m" * POST_SIZE, set()

    async def exchange(kind, k, n):
        kept = "cache" in kind
        pair = n // 2
        path = f"/cache?{pair % 1500 if pair % 4 else 2000 + pair // 4 % 300}" if kept else k["path"]
        if kept and idle:
            reader, writer = idle.pop()
        else:
            reader, writer = await asyncio.open_connection("127.0.0.1", port_of(name, k), ssl=context if k.get("tls") else None)
        reuse = False
        try:
            method = f"POST {path} HTTP/1.1\r\nContent-Length: {POST_SIZE}" if k.get("post") else f"GET {path} HTTP/1.1"
            writer.write(f"{method}\r\nHost: localhost\r\n{'' if kept else 'Connection: close' + chr(13) + chr(10)}\r\n".encode())
            if k.get("post"):
                writer.write(body[:POST_SIZE // 4] if k.get("leaves") else body)
            await writer.drain()
            if k.get("post") and k.get("leaves"):
                await asyncio.sleep(0.05)
                return 200, "-"
            status, length, cache, closes = await respond(reader)
            if k.get("leaves"):
                await reader.readexactly(16 << 10)
                return status, "-"
            await reader.readexactly(length)
            reuse = kept and not closes
            return (status if length == k["length"] else -1), cache
        finally:
            if reuse:
                idle.append((reader, writer))
            elif k.get("leaves"):
                writer.transport.abort()
            else:
                writer.close()

    async def one(kind, k, n, log):
        at, begun = time.time(), time.monotonic()
        try:
            status, cache = await asyncio.wait_for(exchange(kind, k, n), 10)
        except (OSError, EOFError, asyncio.TimeoutError, asyncio.LimitOverrunError, ValueError, TypeError) as e:
            status, cache = -1, type(e).__name__
        log.write(f"{int(at * 1e6)}\t{status}\t{int((time.monotonic() - begun) * 1e6)}\t{cache}\n")

    async def paced(kind, k):
        begun = time.monotonic()
        with open(log_of(name, kind), "w") as log:
            mine = set()
            for n in range(seconds * k["rate"]):
                await asyncio.sleep(max(0, begun + n / k["rate"] - time.monotonic()))
                task = asyncio.create_task(one(kind, k, n, log))
                mine.add(task)
                task.add_done_callback(mine.discard)
            if mine:
                await asyncio.wait(mine)

    await asyncio.gather(*(paced(kind, k) for kind, k in CHURN.items()))


def python_clients(name, seconds, cpu, failures):
    try:
        r = subprocess.run(["taskset", "-c", bench.cpu_list(cpu), "python3", __file__, "--clients", name, "--seconds", str(seconds)],
                           capture_output=True, text=True, timeout=seconds + 60)
        if r.returncode:
            failures.append(f"{name}: the clients failed: {r.stderr.strip()[-600:]}")
    except subprocess.TimeoutExpired:
        failures.append(f"{name}: the clients did not finish")


def connections(name):
    ports = tuple(f":{p:04X}" for p in (bench.PORTS[name], tls_port(bench.PORTS[name])))
    with open("/proc/net/tcp") as f:
        return sum(1 for line in f if (c := line.split())[3] == "01" and c[1].endswith(ports))


def title(pid):
    try:
        with open(f"/proc/{pid}/cmdline") as f:
            return f.read()
    except OSError:
        return ""


def workers(server):
    return {pid for pid in server.children() if not re.search("cache (loader|manager)", title(pid))}


def open_files(server):
    n = 0
    for pid in server.pids():
        try:
            n += len(os.listdir(f"/proc/{pid}/fd"))
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
    return n


def cpu_busy(cpu):
    busy = 0
    with open("/proc/stat") as f:
        for line in f:
            c = line.split()
            if c[0] in {f"cpu{n}" for n in cpu}:
                busy += sum(map(int, c[1:9])) - int(c[4]) - int(c[5])
    return busy


class Counter:
    def __init__(self, name, cpu):
        self.name, self.cpu, self.polls = name, cpu, []
        self.connection = http.client.HTTPConnection("127.0.0.1", bench.PORTS[name], timeout=60)
        self.poll()

    def poll(self):
        self.connection.request("GET", "/_status")
        text = self.connection.getresponse().read().decode()
        requests = int(re.search(r"^ \d+ \d+ (\d+)", text, re.M)[1])
        self.polls.append((time.monotonic(), requests - len(self.polls), cpu_busy(self.cpu)))

    def run(self, begun, seconds, failures):
        try:
            for i in range(1, seconds + 1):
                left = begun + i - time.monotonic()
                if left > -1:
                    time.sleep(max(0, left))
                    self.poll()
        except (OSError, http.client.HTTPException, TypeError) as e:
            failures.append(f"{self.name}: stub_status was not read: {type(e).__name__}: {e}")

    def finish(self, begun, failures):
        rows = [{"from": round(a[0] - begun, 3), "to": round(b[0] - begun, 3), "requests": b[1] - a[1],
                 "load_cpu_percent": round((b[2] - a[2]) / bench.TICK / (b[0] - a[0]) * 100, 1)}
                for a, b in zip(self.polls, self.polls[1:])]
        try:
            self.poll()
        except (OSError, http.client.HTTPException, TypeError) as e:
            failures.append(f"{self.name}: stub_status was not read at the end: {type(e).__name__}: {e}")
        self.connection.close()
        return rows, self.polls[-1][1] - self.polls[0][1]


def watch(servers, seconds, reload_at, load_cpu, begun, samples, load, failures):
    ticks, at, busy = {n: sum(s.usage()[2]) for n, s in servers.items()}, time.monotonic(), cpu_busy(load_cpu)
    old = {n: set() for n in servers}
    for i in range(1, seconds + 1):
        time.sleep(max(0, begun + i - time.monotonic()))
        now, b = time.monotonic(), cpu_busy(load_cpu)
        load.append(round((b - busy) / bench.TICK / (now - at) / len(load_cpu) * 100, 1))
        for name, s in servers.items():
            if s.proc.poll() is not None:
                failures.append(f"{name} died after {i} s")
                return
            rss, threads, used = s.usage()
            samples[name].append({"second": i, "rss_mb": round(rss / 1024, 2),
                                  "cpu_percent": round((sum(used) - ticks[name]) / bench.TICK / (now - at) * 100, 1),
                                  "open_files": open_files(s), "threads": threads, "connections": connections(name),
                                  **({"old_worker": bool(old[name])} if reload_at else {})})
            if old[name]:
                old[name] &= workers(s)
            ticks[name] = sum(used)
        at, busy = now, b
        if i in reload_at:
            for name, s in servers.items():
                old[name] = workers(s)
                os.kill(s.proc.pid, signal.SIGHUP)


def p99(values):
    return sorted(values)[int(len(values) * .99)] / 1000


def latencies(name, kinds, began, seconds, errors, unanswered):
    every, per_kind, caches = collections.defaultdict(list), {}, collections.Counter()
    for kind, k in kinds.items():
        mine, done = collections.defaultdict(list), 0
        path = log_of(name, kind)
        with open(path) if os.path.exists(path) else open(os.devnull) as f:
            for line in f:
                at, status, us, *cache = line.split()
                if "tool" not in k and kinds is CHURN and status != "200":
                    errors[name, kind] += 1
                second = max(0, int(int(at) / 1e6 - began))
                if status == "-1" or second >= seconds:
                    continue
                done += 1
                if cache and cache[0] != "-":
                    caches[cache[0]] += 1
                if not k.get("leaves"):
                    mine[second].append(int(us))
        for second, values in mine.items():
            every[second] += values
        p99s = [p99(v) for v in mine.values()]
        per_kind[kind] = {"wanted_rate": k["rate"], "rate": round(done / seconds, 1), "errors": errors[name, kind],
                          "unanswered": unanswered[name, kind],
                          "seconds": {s + 1: {"requests": len(v), "p99_ms": p99(v), "slowest_ms": max(v) / 1000} for s, v in sorted(mine.items())},
                          **({"p99_ms": round(statistics.median(p99s), 3),
                              "slow_seconds": sum(p > LIMIT * statistics.median(p99s) for p in p99s),
                              "slowest_ms": max(map(max, mine.values())) / 1000} if mine else {})}
    return ([{"second": s + 1, "p99_ms": p99(v), "slowest_ms": max(v) / 1000, "requests": len(v)} for s, v in sorted(every.items())],
            per_kind, dict(caches))


def slope(points):
    if len(points) < 2:
        return 0.0
    return statistics.linear_regression([s for s, _ in points], [v for _, v in points]).slope * 60


def old_worker_rows(r, name):
    old, rss = ({s["second"]: s[key] for s in r["samples"][name]} for key in ("old_worker", "rss_mb"))
    stayed = []
    for at, end in zip(r["reload_at"], [*r["reload_at"][1:], r["seconds"]]):
        n = sum(old.get(s, False) for s in range(at + 1, end + 1))
        stayed.append(f"{n} or more" if n == end - at else str(n))
    return {"Memory in the last second before each reload and the end, MB":
                ", ".join(f"{rss[s]:.1f}" for s in [*r["reload_at"], r["seconds"]] if s in rss),
            "Seconds without and with an old worker": f"{len(old) - sum(old.values())}, {sum(old.values())}",
            "Old worker, seconds it stayed after each reload": ", ".join(stayed)}


def part_of_kind(r, name, kind, part):
    old = {s["second"]: s["old_worker"] for s in r["samples"][name]}
    seconds = r["kinds"][name][kind]["seconds"]
    without = [v["p99_ms"] for s, v in seconds.items() if old.get(s) is False]
    wanted = [s for s in old if old[s] == part]
    mine = [seconds[s] for s in wanted if s in seconds]
    if not wanted:
        return ["-"] * 4
    slow = sum(v["p99_ms"] > LIMIT * statistics.median(without) for v in mine) + len(wanted) - len(mine) if without else "-"
    return [round(sum(v["requests"] for v in mine) / len(wanted), 1),
            round(statistics.median(v["p99_ms"] for v in mine), 3) if mine else "-", slow,
            max((v["slowest_ms"] for v in mine), default="-")]


def old_worker_table(r):
    lines = ["", "| nginx / twinx | old worker | answered a second | median p99, ms | "
             f"seconds with no answer or above {LIMIT} times the median without an old worker | slowest, ms |",
             "|---|---|--:|--:|--:|--:|"]
    for kind in r["kinds"]["nginx"]:
        for part in (False, True):
            cells = zip(*(part_of_kind(r, n, kind, part) for n in NAMES))
            lines.append(f"| {kind} | {'yes' if part else 'no'} | " + " | ".join(f"{a} / {b}" for a, b in cells) + " |")
    return lines


def full_part(r, name, start, end):
    polls = [p for p in r["polls"][name] if start <= (p["from"] + p["to"]) / 2 < end]
    samples = [s for s in r["samples"][name] if start < s["second"] <= end]
    return (sum(p["requests"] for p in polls) / sum(p["to"] - p["from"] for p in polls) if polls else None,
            statistics.mean(s["cpu_percent"] for s in samples) if samples else None,
            samples[-1]["rss_mb"] if samples else None)


def full_table(r):
    seconds, minutes = r["seconds"], r["seconds"] >= 180
    edges = [*range(0, seconds, 60), seconds] if minutes else [seconds * i / 4 for i in range(5)]
    parts = {n: [full_part(r, n, a, b) for a, b in zip(edges, edges[1:])] for n in NAMES}
    lines = ["", f"| {'minute' if minutes else 'seconds'} | requests a second, nginx | twinx | CPU, mean, %, nginx | twinx | "
             "memory at its end, MB, nginx | twinx |", "|---|--:|--:|--:|--:|--:|--:|"]
    for i, (a, b) in enumerate(zip(edges, edges[1:])):
        cells = [f"{v:.{digits}f}" if v is not None else "-"
                 for values, digits in zip(zip(*(parts[n][i] for n in NAMES)), (0, 1, 1)) for v in values]
        lines.append(f"| {i + 1 if minutes else f'{a:g} to {b:g}'} | " + " | ".join(cells) + " |")
    lines += [""]
    if minutes:
        last = seconds // 60
        for n in NAMES:
            first, end = parts[n][1][0], parts[n][last - 1][0]
            ratio = f"{end / first:.3f}" if first and end is not None else "not known"
            lines += [f"{n}: requests a second in minute {last} divided by minute 2: {ratio}", ""]
    for n in NAMES:
        cpu, busy = [s["cpu_percent"] for s in r["samples"][n]], [p["load_cpu_percent"] for p in r["polls"][n]]
        if cpu and busy and statistics.median(cpu) < FULL_CPU:
            lines += [f"{n} was not at full load: its median CPU was {statistics.median(cpu):.1f} %, "
                      f"and its load CPU was {statistics.median(busy):.1f} % busy.", ""]
    return lines[:-1]


def summary(r):
    seconds = r["seconds"]
    settled = 60 if seconds >= 120 else seconds // 4
    columns, full = {}, r["load"] in FULL
    for name in NAMES:
        samples, second = r["samples"][name], r["latency"][name]
        rss, cpu = [s["rss_mb"] for s in samples], [s["cpu_percent"] for s in samples]
        tail = [(s["second"], s["rss_mb"]) for s in samples if s["second"] >= settled]
        if not tail or not (second or full):
            columns[name] = None
            continue
        usual, latency = statistics.median(cpu), {}
        if not full:
            p99s = [s["p99_ms"] for s in second]
            limit = statistics.median(p99s) * LIMIT
            slowest = max(second, key=lambda s: s["slowest_ms"])
            latency = {
                "Latency, median of the p99 of each second, ms": f"{statistics.median(p99s):.2f}",
                "Latency, highest p99 of a second, ms": f"{max(p99s):.2f}",
                f"Latency, seconds with a p99 above {LIMIT} times that median": sum(p > limit for p in p99s),
                "Latency, slowest request, ms (second)": f"{slowest['slowest_ms']:.1f} ({slowest['second']})",
            }
        columns[name] = {
            f"Memory after {settled} s, MB": f"{tail[0][1]:.1f}",
            "Memory at the end, MB": f"{rss[-1]:.1f}",
            "Memory, highest, MB": f"{max(rss):.1f}",
            f"Memory, slope after {settled} s, MB a minute": f"{slope(tail):+.2f}",
            **(old_worker_rows(r, name) if r["reload_at"] else {}),
            "CPU, median second, % of one CPU": f"{usual:.1f}",
            "CPU, highest second, %": f"{max(cpu):.1f}",
            "CPU, seconds above twice the median": sum(c > 2 * usual for c in cpu),
            **latency,
            "Open files, start and end": f"{samples[0]['open_files']}, {samples[-1]['open_files']}",
            "Threads, start and end": f"{samples[0]['threads']}, {samples[-1]['threads']}",
            "TCP connections, start and end": f"{samples[0]['connections']}, {samples[-1]['connections']}",
            **({"Requests answered, counted by h2load": r["answered"][name], "Requests, counted by stub_status": r["counted"][name],
                "Requests open when h2load stopped": r["kinds"][name][r["load"]]["unanswered"]}
               if full else {"Requests answered": sum(s["requests"] for s in second)}),
            "Errors": sum(k["errors"] for k in r["kinds"][name].values()),
            "Samples taken": f"{len(samples)} of {seconds}",
        }
    lines = [f"## {r['load']}, {seconds} s", "", f"CPU part {r['cpu_part']}. The measuring took {r['took_seconds']} s."]
    if r["load_cpu_percent"]:
        lines += [f"The CPUs of the load and the upstream: median second {statistics.median(r['load_cpu_percent']):.1f} % busy, "
                  f"highest {max(r['load_cpu_percent']):.1f} %."]
    lines += [f"FAILED: {f}" for f in r["failures"]]
    if all(columns.values()):
        lines += ["", "| | nginx | twinx |", "|---|--:|--:|"]
        lines += [f"| {label} | {columns['nginx'][label]} | {columns['twinx'][label]} |" for label in columns["nginx"]]
    if full:
        return "\n".join(lines + full_table(r)) + "\n"
    lines += ["", "| nginx / twinx | wanted a second | answered a second | errors | open when a load tool stopped | "
              f"median p99, ms | seconds above {LIMIT} times it | slowest, ms |", "|---|--:|--:|--:|--:|--:|--:|--:|"]
    for kind, k in r["kinds"]["nginx"].items():
        pair = [k, r["kinds"]["twinx"][kind]]
        both = lambda key: " / ".join(str(p.get(key, "-")) for p in pair)
        lines.append(f"| {kind} | {k['wanted_rate']} | {both('rate')} | {both('errors')} | {both('unanswered')} | "
                     f"{both('p99_ms')} | {both('slow_seconds')} | {both('slowest_ms')} |")
    if r["reload_at"]:
        lines += old_worker_table(r)
    if any(r["cache"].values()):
        lines += [""] + [f"Cache, {n}: " + ", ".join(f"{c} {v}" for v, c in sorted(r["cache"][n].items())) for n in NAMES]
    return "\n".join(lines) + "\n"


def measure(args):
    full, reloads = args.load in FULL, args.load == "reload"
    kinds = {args.load: FULL[args.load]} if full else CHURN if args.load == "churn" else STEADY
    every = min(60, args.seconds // 2)
    reload_at = list(range(every, args.seconds, every)) if reloads else []
    mine = sorted(os.sched_getaffinity(0))
    if len(mine) < 4:
        raise SystemExit("four CPUs are needed")
    load_cpu = mine[2:4]
    os.sched_setaffinity(0, load_cpu)
    certs.make(WORK)
    with open(f"{WORK}/body", "wb") as f:
        f.write(b"m" * POST_SIZE)
    prefix = f"{WORK}/backend"
    bench.write_prefix(prefix, {"html/4k.bin": 4096, "html/1m.bin": 1 << 20})
    backend = bench.start(args.nginx, prefix, bench.BACKEND_CONF.format(
        prefix=prefix, port=BACKEND, tls=BACKEND_TLS, h2=BACKEND_H2, verified=BACKEND_VERIFIED, work=WORK, body="b" * 100,
        headers="", only=bench.NGINX_HTTP.format(prefix=prefix) + (UNLIMITED if full else "")), load_cpu, "backend")
    servers = {}
    try:
        backend.wait()
        for i, name in enumerate(NAMES):
            prefix, q = f"{WORK}/{name}", scenario(name, full)
            bench.write_prefix(prefix, q["files"])
            servers[name] = bench.start(getattr(args, name), prefix, bench.write_conf(name, q, prefix, 1), [mine[i]], name)
            servers[name].wait()
        check_answers(kinds)
        for s in servers.values():
            s.workers = {pid for pid in s.children() if "cache loader" not in title(pid)}
        samples, load, failures = {n: [] for n in NAMES}, [], []
        errors, unanswered, answered = collections.Counter(), collections.Counter(), collections.Counter()
        cpu_of = {n: [cpu] for n, cpu in zip(NAMES, load_cpu)} if full else dict.fromkeys(NAMES, load_cpu)
        counters = {n: Counter(n, cpu_of[n]) for n in NAMES} if full else {}
        began, begun = time.time(), time.monotonic()
        threads = [threading.Thread(target=c.run, args=(begun, args.seconds, failures)) for c in counters.values()]
        for name in NAMES:
            if args.load == "churn":
                threads.append(threading.Thread(target=python_clients, args=(name, args.seconds, load_cpu, failures)))
            else:
                segment = SEGMENT if reloads else args.seconds
                threads += [threading.Thread(target=h2load, args=(name, kind, k, args.seconds, segment, cpu_of[name], errors, unanswered, failures, answered))
                            for kind, k in kinds.items()]
        for t in threads:
            t.start()
        watch(servers, args.seconds, reload_at, load_cpu, begun, samples, load, failures)
        for t in threads:
            t.join()
        took = round(time.monotonic() - begun, 1)
        counted = {n: c.finish(begun, failures) for n, c in counters.items()}
        for name, s in servers.items():
            if s.proc.poll() is not None or not (reloads or s.alive()):
                failures.append(f"{name} died, or lost a worker: {s.error_text()}")
            failures += [f"{name} panicked at {p}" for p in s.new_panics()]
            with open(f"{s.prefix}/logs/error.log", errors="replace") as f:
                failures += [f"{name}: {line.strip()}" for line in f
                             if re.search(r"exited on signal|exited with (fatal )?code [1-9]|panicked at", line)]
            if len(samples[name]) < args.seconds * .9:
                failures.append(f"{name}: {len(samples[name])} samples of {args.seconds}")
    finally:
        for s in [*servers.values(), backend]:
            s.stop()
    r = {"load": args.load, "seconds": args.seconds, "took_seconds": took, "failures": failures, "reload_at": reload_at, "load_cpu_percent": load,
         "samples": samples, "latency": {}, "kinds": {}, "cache": {}}
    if full:
        r |= {"polls": {n: c[0] for n, c in counted.items()}, "counted": {n: c[1] for n, c in counted.items()}, "answered": dict(answered)}
    with open("/proc/cpuinfo") as f:
        r["cpu_part"] = ", ".join(sorted(set(re.findall(r"^CPU part\s*: (\S+)", f.read(), re.M)))) or "unknown"
    for name in NAMES:
        if full:
            r["answered"].setdefault(name, 0)
            r["latency"][name], r["cache"][name] = [], {}
            r["kinds"][name] = {args.load: {"errors": errors[name, args.load], "unanswered": unanswered[name, args.load]}}
            continue
        r["latency"][name], r["kinds"][name], r["cache"][name] = latencies(name, kinds, began, args.seconds, errors, unanswered)
    with open(f"{args.out}/{args.load}.json", "w") as f:
        json.dump(r, f)
    with open(f"{args.out}/{args.load}.md", "w") as f:
        f.write(summary(r))
    print(summary(r))
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--load", choices=("steady", "churn", "reload", *FULL))
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--twinx")
    parser.add_argument("--nginx", default="/usr/sbin/nginx")
    parser.add_argument("--out")
    parser.add_argument("--clients", choices=NAMES)
    args = parser.parse_args()
    if args.clients:
        asyncio.run(clients(args.clients, args.seconds))
        return 0
    return measure(args)


if __name__ == "__main__":
    sys.exit(main())
