import json
import statistics
import sys

path, first, second, rounds, seconds, cpus = sys.argv[1:7]
rows = [json.loads(l) for l in open(path) if l.strip()]
scenarios = list(dict.fromkeys(r["scenario"] for r in rows))


def rps(r):
    return (r["requests"] - r["bad_status"]) / (r["duration_us"] / 1e6)


def errors(r):
    return r["connect_errors"] + r["read_errors"] + r["write_errors"] + r["timeouts"] + r["bad_status"]


def median(runs, f):
    return statistics.median(f(r) for r in runs)


print(f"## {first} against {second}\n")
print(f"Both release binaries on the same runner ({cpus} CPUs), {rounds} rounds of {seconds} s each, "
      "alternating which binary goes first. Medians of the rounds; latencies in ms. "
      "The server is pinned to CPU 0, the nginx upstream to CPU 1, wrk to the rest.\n")
print(f"| Scenario | Binary | req/s | p50 | p90 | p99 | max | errors | req/s against {first} |")
print("|---|---|---:|---:|---:|---:|---:|---:|---:|")
for s in scenarios:
    base = None
    for name in (first, second):
        runs = [r for r in rows if r["scenario"] == s and r["binary"] == name]
        failed = [r for r in runs if "error" in r]
        runs = [r for r in runs if "error" not in r]
        if not runs:
            print(f"| {s} | {name} | {failed[0]['error'] if failed else 'not run'} | | | | | | |")
            continue
        value = median(runs, rps)
        base = value if name == first else base
        ratio = f"{value / base:.2f}" if base else ""
        print(f"| {s} | {name} | {value:,.0f} | {median(runs, lambda r: r['p50_us']) / 1000:.2f} "
              f"| {median(runs, lambda r: r['p90_us']) / 1000:.2f} | {median(runs, lambda r: r['p99_us']) / 1000:.2f} "
              f"| {median(runs, lambda r: r['max_us']) / 1000:.2f} | {sum(errors(r) for r in runs)} | {ratio} |")
print("\n<details><summary>Every round</summary>\n")
print("| Scenario | Binary | Round | req/s | p99 |")
print("|---|---|---:|---:|---:|")
for r in rows:
    if "error" in r:
        print(f"| {r['scenario']} | {r['binary']} | {r['round']} | {r['error']} | |")
    else:
        print(f"| {r['scenario']} | {r['binary']} | {r['round']} | {rps(r):,.0f} | {r['p99_us'] / 1000:.2f} |")
print("\n</details>")
