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
PERF = os.environ.get("PERF", "perf")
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


def window(port, size, seconds=0.5, during=None):
    _, processes, clients, pipeline, what = size
    children = [subprocess.Popen(["taskset", "-c", str((2, 3, 0)[i]), "redis-benchmark", "-p", str(port), "-q", "-c",
                                  str(clients), "-P", str(pipeline), "-n", "1000000000", *what],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(processes)]
    time.sleep(0.3)
    a, t = report(port), time.monotonic()
    during() if during else time.sleep(seconds)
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


def counted(pid, events):
    done = subprocess.run([PERF, "stat", "-x", "|", "-e", ",".join(["task-clock", "context-switches", *events]),
                           "-p", str(pid), "--", "sleep", "2"], capture_output=True, text=True)
    found = {}
    for line in done.stderr.splitlines():
        f = line.split("|")
        if len(f) < 5: continue
        found[f[2]] = None if f[0].startswith("<") else float(f[0]) * (1e6 if f[1] == "msec" else 1)
        if f[4] and float(f[4]) < 99: print("counted only", f[4], "% of the time:", f[2])
    return found


def sampled(pid, event):
    out = os.path.join(HERE, "target/perf.data")
    done = subprocess.run([PERF, "record", "-q", "-e", event, "-F", "4999", "-o", out, "-p", str(pid), "--", "sleep", "3"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return out


def shares(path):
    done = subprocess.run([PERF, "report", "-i", path, "--stdio", "-F", "period,sym", "-t", "|"], capture_output=True, text=True)
    found = {}
    for line in done.stdout.splitlines():
        m = re.match(r"\s*(\d+)\s*\|\s*\[(.)\]\s*(.*?)\s*$", line)
        if not m: continue
        key = ("k " if m[2] == "k" else "u ") + re.sub(r"::h[0-9a-f]{16}$", "", m[3])
        found[key] = found.get(key, 0) + int(m[1])
    total = sum(found.values())
    assert total, done.stdout + done.stderr
    return {k: v / total for k, v in found.items()}


def traced(pid, port, size):
    out = os.path.join(HERE, "target/strace.txt")
    tracer = subprocess.Popen(["strace", "-f", "-c", "-o", out, "-p", str(pid)], stderr=subprocess.PIPE, text=True)
    assert "attached" in tracer.stderr.readline()
    before = report(port)[0]
    window(port, size, 2)
    commands = report(port)[0] - before
    tracer.send_signal(signal.SIGINT); tracer.wait()
    fields = [x.split() for x in open(out) if re.match(r"\s*\d", x)]
    return {f[-1]: round(int(f[3]) / commands, 4) for f in fields if f[-1] != "total" and int(f[3]) / commands > 0.0005}


def profile():
    servers = [("tokio", *ALL["tokio"]), ("tokio again", *ALL["tokio again"]), ("mixed", *ALL["mixed"])]
    names = [s[0] for s in servers]
    children = {n: start(b, p) for n, b, p in servers}
    events = ["instructions:u", "instructions:k", "cycles:u", "cycles:k"]
    first = {}
    window(ALL["tokio"][1], FULL[0], during=lambda: first.update(counted(children["tokio"].pid, events)))
    print("first count, under load:", first)
    hardware = all(first.get(e) is not None for e in events)
    event, unit = ("cycles", "cycles") if hardware else ("cpu-clock", "ns")
    if not hardware: events = []
    print("sampling by", event)
    for size in (NEW, FULL[0]):
        rows, parts = {n: [] for n in names}, {n: [] for n in names}
        for r in range(ROUNDS + 1):
            for i in range(3):
                name, _, port = servers[(r + i) % 3]
                pid, got = children[name].pid, {}
                if not r:
                    window(port, size)
                    continue
                w = window(port, size, during=lambda: got.update(counted(pid, events)))
                commands = got["task-clock"] / 1000 / w[0]
                row = {k: v / commands for k, v in got.items()}
                row["busy"] = w[2]
                window(port, size, during=lambda: sampled(pid, event))
                cost = row["cycles:u"] + row["cycles:k"] if hardware else row["task-clock"]
                rows[name].append(row)
                parts[name].append({k: v * cost for k, v in shares(os.path.join(HERE, "target/perf.data")).items()})
        print(f"-- {size[0]}: per command, median of {ROUNDS} rounds (lowest-highest)")
        for name in names:
            print(f"{name:12}", "; ".join(f"{k} {spread([x[k] for x in rows[name]])}" for k in rows[name][0]))
        mean = {n: {k: sum(x.get(k, 0) for x in parts[n]) / ROUNDS for x in parts[n] for k in x} for n in names}
        for name in names:
            sums = {side: sum(v for k, v in mean[name].items() if k[0] == side) for side in "uk"}
            print(f"{name:12} sampled {unit}: user {sums['u']:.0f} kernel {sums['k']:.0f}")
        every = {k for m in mean.values() for k in m}
        base = {k: (mean["tokio"].get(k, 0) + mean["tokio again"].get(k, 0)) / 2 for k in every}
        gap = {k: mean["mixed"].get(k, 0) - base[k] for k in every}
        print(f"{'tokio':>8} {'again':>8} {'mixed':>8} {'mixed - mean of tokio':>22}  {unit} per command, function")
        for k in sorted(every, key=lambda k: -abs(gap[k]))[:25]:
            print(f"{mean['tokio'].get(k, 0):8.1f} {mean['tokio again'].get(k, 0):8.1f} {mean['mixed'].get(k, 0):8.1f} {gap[k]:+22.1f}  {k[:150]}")
        calls = {n: traced(children[n].pid, p, size) for n, _, p in servers}
        for name in names: print(f"{name:12} system calls per command {calls[name]}")
        print("JSON", json.dumps({"load": size[0], "unit": unit, "rows": rows, "calls": calls, "functions": {
            n: {k[:200]: round(v, 2) for k, v in m.items() if v > 1} for n, m in mean.items()}}))
    for c in children.values(): c.kill(); c.wait()


def echo():
    windows([ECHO], [(n, b, p + 400) for n, b, p in EVERY if n != "loop"], fresh)


{"polls": polls, "calls": calls, "cpu": cpu, "full": full, "quiet": quiet, "parts": parts, "profile": profile, "echo": echo, "late": late, "echo_calls": echo_calls}[PART]()
