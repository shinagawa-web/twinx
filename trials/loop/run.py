import json, os, re, signal, socket, statistics as st, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "target/release")
PART = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 10
FIRST = sys.argv[3] if len(sys.argv) > 3 else "loop"
LOADS = [(1, 1, 60000), (1, 16, 600000), (32, 1, 150000), (32, 16, 1500000)]
ALL = {"tokio": ("on_tokio", 7101), "loop": ("on_loop", 7111), "tokio again": ("on_tokio", 7121), "mixed": ("on_mixed", 7131)}
SERVERS = [(n, *ALL[n]) for n in ("tokio", FIRST, "tokio again")]
EVERY = [(n, *v) for n, v in ALL.items()]
PARTS = [("tokio", "on_tokio", 7101), ("no part", "on_parts", 7111, "none"), ("a buffers", "on_parts", 7121, "a"),
         ("tokio again", "on_tokio", 7131), ("b sweep", "on_parts", 7141, "b"), ("c first", "on_parts", 7151, "c"),
         ("mixed", "on_mixed", 7161), ("d all", "on_parts", 7171, "abc"), ("a and b", "on_parts", 7181, "ab")]
PING = ["-t", "ping_mbulk"]
FULL = [("c=192 P=1", 3, 64, 1, PING), ("c=192 P=16", 3, 64, 16, PING)]
NEW = ("PING c=32 new connections", 2, 16, 1, PING + ["-k", "0"])
ECHO = ("ECHO c=32 new connections", 2500)


def start(binary, port, *more):
    child = subprocess.Popen(["taskset", "-c", "1", os.path.join(BIN, binary), str(port), *more])
    while True:
        try:
            report(port)
            return child
        except ConnectionRefusedError:
            assert child.poll() is None
            time.sleep(0.01)


def report(port):
    with socket.create_connection(("127.0.0.1", port + 1)) as s:
        return [int(x) for x in s.makefile().read().split()]


def load(port, clients, pipeline, count):
    before = report(port)
    done = subprocess.run(["taskset", "-c", "2,3", "redis-benchmark", "-p", str(port), "-t", "ping_mbulk", "-q",
                           "-c", str(clients), "-P", str(pipeline), "-n", str(count)], capture_output=True, text=True)
    assert "requests per second" in done.stdout, done
    d = [b - a for a, b in zip(before, report(port))]
    assert count <= d[0] <= count + 100, d[:5]
    return d, float(re.findall(r"([\d.]+) requests per second", done.stdout)[-1])


def spread(values):
    return f"{st.median(values):.3f} ({min(values):.3f}-{max(values):.3f})"


def paired(values):
    low, _, high = st.quantiles(values, n=4)
    return f"{spread(values)}, middle half {low:.1f} to {high:.1f}"


def cpu():
    children = [start(b, p) for _, b, p in SERVERS]
    rows = {}
    for r in range(ROUNDS + 1):
        for size in LOADS:
            for i in range(3):
                name, _, port = SERVERS[(r + i) % 3]
                d, rps = load(port, *size)
                if r: rows.setdefault(size, {}).setdefault(name, []).append((d[1] / d[0], d[2] / d[0], rps))
    for c in children: c.kill(); c.wait()
    json.dump([[k, v] for k, v in rows.items()], open(os.path.join(HERE, "target/cpu.json"), "w"))
    for (c, p, _), by in rows.items():
        print(f"-- c={c} P={p}")
        for name, v in by.items():
            print(f"{name:12} cpu {spread([u + s for u, s, _ in v])} user {spread([u for u, _, _ in v])} "
                  f"sys {spread([s for _, s, _ in v])} rps {st.median(x for _, _, x in v):.0f}")
        for name in (FIRST, "tokio again"):
            pairs = [100 * ((a[0] + a[1]) / (b[0] + b[1]) - 1) for a, b in zip(by[name], by["tokio"])]
            print(f"{name:12} against tokio, per round, %: {paired(pairs)}")


def polls():
    for name, binary, port in SERVERS[:2]:
        child = start(binary, port, "count")
        for size in LOADS:
            for _ in range(3):
                d, _ = load(port, *size)
                print(f"{name:6} c={size[0]} P={size[1]} polls {d[3] / d[0]:.4f} wakes {d[4] / d[0]:.4f}")
        child.kill(); child.wait()


def calls():
    for name, binary, port in SERVERS[:2]:
        child = start(binary, port)
        for c, p, n in LOADS:
            for _ in range(2):
                out = os.path.join(HERE, "target/strace.txt")
                tracer = subprocess.Popen(["strace", "-c", "-o", out, "-p", str(child.pid)], stderr=subprocess.PIPE, text=True)
                assert "attached" in tracer.stderr.readline()
                d, _ = load(port, c, p, n // 4)
                tracer.send_signal(signal.SIGINT); tracer.wait()
                fields = [x.split() for x in open(out) if re.match(r"\s*\d", x)]
                found = {f[-1]: int(f[3]) for f in fields if f[-1] != "total"}
                print(f"{name:6} c={c} P={p}", {k: round(v / d[0], 4) for k, v in found.items() if v / d[0] > 0.0005})
        child.kill(); child.wait()


def echo_calls():
    for name, binary, port in SERVERS[:2]:
        port += 600
        child = start(binary, port)
        out = os.path.join(HERE, "target/strace.txt")
        for _ in range(2):
            tracer = subprocess.Popen(["strace", "-c", "-o", out, "-p", str(child.pid)], stderr=subprocess.PIPE, text=True)
            assert "attached" in tracer.stderr.readline()
            before = report(port)[0]
            fresh(port, ECHO)
            commands = report(port)[0] - before
            tracer.send_signal(signal.SIGINT); tracer.wait()
            fields = [x.split() for x in open(out) if re.match(r"\s*\d", x)]
            found = {f[-1]: int(f[3]) for f in fields if f[-1] != "total"}
            print(f"{name:6} {ECHO[0]}", {k: round(v / commands, 3) for k, v in found.items() if v / commands > 0.005})
        child.kill(); child.wait()


def fresh(port, size):
    before, t = report(port), time.monotonic()
    done = subprocess.run(["taskset", "-c", "2,3", "redis-benchmark", "-p", str(port), "-q", "-c", "32", "-k", "0",
                           "-n", str(size[1]), "echo", "hi"], capture_output=True, text=True)
    after, wall = report(port), time.monotonic() - t
    rps = float(re.findall(r"([\d.]+) requests per second", done.stdout)[-1])
    d = [y - x for x, y in zip(before[:5], after[:5])]
    return (d[1] + d[2]) / d[0], rps, 100 * (d[1] + d[2]) / wall / 1e6


def window(port, size, seconds=0.5):
    _, processes, clients, pipeline, what = size
    children = [subprocess.Popen(["taskset", "-c", str((2, 3, 0)[i]), "redis-benchmark", "-p", str(port), "-q", "-c",
                                  str(clients), "-P", str(pipeline), "-n", "1000000000", *what],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(processes)]
    time.sleep(0.3)
    a, t = report(port), time.monotonic()
    time.sleep(seconds)
    b, wall = report(port), time.monotonic() - t
    assert all(c.poll() is None for c in children)
    for c in children: c.kill(); c.wait()
    time.sleep(0.05)
    d = [y - x for x, y in zip(a[:5], b[:5])]
    return (d[1] + d[2]) / d[0], d[0] / wall, 100 * (d[1] + d[2]) / wall / 1e6, b[5:], d[3] / d[0]


def windows(sizes, servers, measure=window):
    children = [start(*s[1:]) for s in servers]
    for size in sizes:
        rows = {}
        for r in range(ROUNDS + 1):
            for i in range(len(servers)):
                name, _, port = servers[(r + i) % len(servers)][:3]
                got = measure(port, size)
                if r: rows.setdefault(name, []).append(got)
        print(f"-- {size[0]}")
        print(json.dumps({k: [x[:3] for x in v] for k, v in rows.items()}))
        for name in [s[0] for s in servers]:
            v = rows[name]
            print(f"{name:12} cpu {spread([x[0] for x in v])} rps {spread([x[1] for x in v])} busy {spread([x[2] for x in v])}")
            if len(v[0]) > 4: print(f"   answered before a task, share of commands {spread([x[4] for x in v])}")
            if name == "tokio": continue
            for i, what in enumerate(("cpu", "rps")):
                print(f"   {what} against tokio, per round, %: "
                      f"{paired([100 * (a[i] / b[i] - 1) for a, b in zip(v, rows['tokio'])])}")
    for c in children: c.kill(); c.wait()


def late():
    for name in ("tokio", "mixed"):
        binary, port = ALL[name]
        child = start(binary, port, "timer")
        report(port)
        time.sleep(1.5)
        idle = report(port)[5:]
        rows = [("idle", idle)]
        for size in FULL:
            runs = []
            for _ in range(ROUNDS): runs += window(port, size)[3]
            rows.append((size[0], runs))
        for what, v in rows:
            v.sort()
            print(f"{name:6} {what:11} n={len(v)} us late: median {v[len(v) // 2]} p99 {v[len(v) * 99 // 100]} max {v[-1]}")
        child.kill(); child.wait()


def full():
    windows(FULL, EVERY)


def quiet():
    windows([NEW, *FULL], EVERY)


def parts():
    sizes = [NEW, *FULL]
    windows([sizes[int(os.environ["LOAD"])]] if "LOAD" in os.environ else sizes, PARTS[:1] + PARTS[:0:-1])


def echo():
    windows([ECHO], [(n, b, p + 400) for n, b, p in EVERY if n != "loop"], fresh)


{"polls": polls, "calls": calls, "cpu": cpu, "full": full, "quiet": quiet, "parts": parts, "echo": echo, "late": late, "echo_calls": echo_calls}[PART]()
