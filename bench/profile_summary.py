#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

LINE = re.compile(r"^\s+([0-9.]+)%\s+(\S+)\s+(\[.\])\s+(.*?)\s*$")
HASH = re.compile(r"::h[0-9a-f]{16}$")


def symbols(path):
    shares = {}
    for line in path.read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        share, dso, kind, name = m.groups()
        key = f"{dso} {kind} {HASH.sub('', name)}"
        shares[key] = shares.get(key, 0.0) + float(share)
    return shares


def rate(path):
    for line in reversed(path.read_text(errors="replace").splitlines()):
        if line.startswith("{"):
            data = json.loads(line)
            if data.get("duration_us"):
                return data["requests"] / (data["duration_us"] / 1e6)
    return None


def average(maps):
    total = {}
    for m in maps:
        for k, v in m.items():
            total[k] = total.get(k, 0.0) + v
    return {k: v / len(maps) for k, v in total.items()} if maps else {}


def cell(name):
    return "`" + name.replace("|", "\\|").replace("`", "'") + "`"


def main():
    out = Path(sys.argv[1])
    slots = [s.split("=", 1) for s in sys.argv[2:]]
    rounds = sorted({int(p.name.split("-")[1]) for slot, _ in slots for p in (out / slot).glob("round-*")})

    print("### Requests per second")
    print()
    print("| round | " + " | ".join(ref for _, ref in slots) + " |")
    print("|---" * (len(slots) + 1) + "|")
    rates = {slot: [] for slot, _ in slots}
    for r in rounds:
        row = []
        for slot, _ in slots:
            v = rate(out / slot / f"round-{r}" / "wrk.txt")
            if v is not None:
                rates[slot].append(v)
            row.append("-" if v is None else f"{v:.0f}")
        print(f"| {r} | " + " | ".join(row) + " |")
    means = [sum(rates[s]) / len(rates[s]) if rates[s] else None for s, _ in slots]
    print("| mean | " + " | ".join("-" if m is None else f"{m:.0f}" for m in means) + " |")
    if len(slots) == 2 and all(means):
        print()
        print(f"{slots[1][1]} / {slots[0][1]}: {means[1] / means[0]:.3f}")
    print()

    shares = {slot: average([symbols(p / "symbols.txt") for p in sorted((out / slot).glob("round-*"))]) for slot, _ in slots}

    print("### Top 30 symbols by self time (mean share over rounds)")
    print()
    tops = {slot: sorted(shares[slot].items(), key=lambda kv: -kv[1])[:30] for slot, _ in slots}
    print("| # | " + " | ".join(f"{ref} | %" for _, ref in slots) + " |")
    print("|---" * (2 * len(slots) + 1) + "|")
    for i in range(max(len(t) for t in tops.values())):
        row = []
        for slot, _ in slots:
            if i < len(tops[slot]):
                name, v = tops[slot][i]
                row += [cell(name), f"{v:.2f}"]
            else:
                row += ["", ""]
        print(f"| {i + 1} | " + " | ".join(row) + " |")
    print()

    if len(slots) == 2:
        a, b = (shares[s] for s, _ in slots)
        changes = sorted(((k, a.get(k, 0.0), b.get(k, 0.0)) for k in set(a) | set(b)), key=lambda t: -abs(t[2] - t[1]))[:20]
        print("### 20 largest changes in self-time share")
        print()
        print(f"| symbol | {slots[0][1]} % | {slots[1][1]} % | change |")
        print("|---|---|---|---|")
        for name, x, y in changes:
            print(f"| {cell(name)} | {x:.2f} | {y:.2f} | {y - x:+.2f} |")
        print()


if __name__ == "__main__":
    main()
