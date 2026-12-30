import json, os, re, signal, socket, statistics as st, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "target/release")
PART = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 10
LOADS = [(1, 1, 60000), (1, 16, 600000), (32, 1, 150000), (32, 16, 1500000)]
SERVERS = [("tokio", "on_tokio", 7101), ("loop", "on_loop", 7111), ("tokio again", "on_tokio", 7121)]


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
    assert count <= d[0] <= count + 100, d
    return d, float(re.findall(r"([\d.]+) requests per second", done.stdout)[-1])


def spread(values):
    return f"{st.median(values):.3f} ({min(values):.3f}-{max(values):.3f})"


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
        for name in ("loop", "tokio again"):
            pairs = [100 * ((a[0] + a[1]) / (b[0] + b[1]) - 1) for a, b in zip(by[name], by["tokio"])]
            print(f"{name:12} against tokio, per round, %: {spread(pairs)}")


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


{"polls": polls, "calls": calls, "cpu": cpu}[PART]()
