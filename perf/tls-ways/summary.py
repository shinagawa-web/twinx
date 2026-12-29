import json
import statistics
import sys

found = {}
for path in sys.argv[1:]:
    for q in json.load(open(path))["scenarios"]:
        kind, *ways = q["name"].split(", ")
        for name, s in q["servers"].items():
            if "median" not in s or "requests" not in s["median"]:
                continue
            way = f"{name}, {ways[0]}" if kind == "real" else "nginx beside the ways" if name == "nginx" else ways[name == "twinx"]
            r = s["median"]
            found.setdefault(way, []).append([r["user_seconds"] * 1e6 / r["requests"], r["system_seconds"] * 1e6 / r["requests"], r["cpu_seconds"] * 1e6 / r["requests"], r["rps"]])
for way, rows in sorted(found.items()):
    middle = [statistics.median(c) for c in zip(*rows)]
    print(f"{way:24} n={len(rows)} user {middle[0]:4.0f} kernel {middle[1]:4.0f} all {middle[2]:4.0f} ({min(r[2] for r in rows):.0f} to {max(r[2] for r in rows):.0f}) rps {middle[3]:.0f}")
