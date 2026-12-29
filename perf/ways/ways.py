import json
import os
import sys
import time

sys.path.insert(0, "/perf")
import bench

T, W = "/twinx/twinx", "/ways/start.py"
WAYS = {
    "base": (T, {}),
    "1 register first": (T, {"TRIAL_REGISTER_FIRST": "1"}),
    "1 register first + ctl DEL": (T, {"TRIAL_REGISTER_FIRST": "1", "TRIAL_DELETE_AT_CLOSE": "1"}),
    "2 one accept a turn": (T, {"TRIAL_ACCEPT_ONE": "1"}),
    "3 timeout 0 loop": (T, {"TRIAL_SPIN": "1"}),
    "3 SO_BUSY_POLL 50": (W, {"START_SO_BUSY_POLL": "50"}),
    "3 EPIOCSPARAMS 50": (W, {"START_EPOLL_BUSY_POLL": "50"}),
    "4 DEFER_ACCEPT": (W, {"START_DEFER_ACCEPT": "5"}),
    "5 NODELAY never": (T, {"TRIAL_NODELAY_OFF": "1"}),
    "5 NODELAY at accept": (T, {"TRIAL_NODELAY_AT_ACCEPT": "1"}),
    "5 QUICKACK off": (T, {"TRIAL_QUICKACK_OFF": "1"}),
    "6 LINGER 0": (T, {"TRIAL_LINGER0": "1"}),
    "7 level": (T, {"TRIAL_LEVEL": "1"}),
    "8 1 event a call": (T, {"TRIAL_EVENTS": "1"}),
    "8 8 events a call": (T, {"TRIAL_EVENTS": "8"}),
}
NAMES = ("return, 64 connections", "return, a new connection per request, 64 connections")
rnd, seconds, warmup = int(sys.argv[1]), float(sys.argv[2]), 1
only = sys.argv[3:]
server_cpu, load_cpu = bench.cpus(sorted(os.sched_getaffinity(0)))
os.sched_setaffinity(0, load_cpu)
scenarios = [q for n in NAMES for q in bench.SCENARIOS if q["name"] == n]
prefix = "/work/twinx"
for d in ("conf", "logs"):
    os.makedirs(f"{prefix}/{d}", exist_ok=True)
names = [n for n in WAYS if not only or n in only]
middle = names[1:] if not only else []
if middle:
    k = rnd * 5 % len(middle)
    middle = middle[k:] + middle[:k]
    names = ["base"]
    for i in range(0, len(middle), 3):
        names += middle[i:i + 3] + ["base"]
for name in names:
    binary, env = WAYS[name]
    for q in scenarios:
        os.environ.update(env)
        s = bench.start(binary, prefix, f"listen 127.0.0.1:{bench.PORTS['twinx']} ;", server_cpu, "twinx")
        for k in env:
            del os.environ[k]
        row = {"round": rnd, "way": name, "scenario": "close" if q.get("close") else "kept"}
        try:
            s.wait()
            got = bench.answer(s.port, q)
            assert got == q["expect"], got
            bench.load(s.port, q, warmup, load_cpu)
            before, began = s.usage()[2], time.monotonic()
            r = bench.load(s.port, q, int(seconds), load_cpu)
            took, after = time.monotonic() - began, s.usage()[2]
            if "error" in r:
                raise RuntimeError(r["error"])
            user, system = ((b - a) / bench.TICK for a, b in zip(before, after))
            n = r["requests"]
            row.update(rps=r["rps"], user=user / n * 1e6, kernel=system / n * 1e6, cpu=(user + system) / took,
                       p50=r["p50_ms"], p99=r["p99_ms"], errors=r["socket_errors"], bad=r["bad_status"])
        except Exception as e:
            row["error"] = f"{type(e).__name__}: {e} {s.error_text()}"
        s.stop()
        print(json.dumps(row), flush=True)
