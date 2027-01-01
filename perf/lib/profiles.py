import collections
import gzip
import json
import os
import re
import signal
import subprocess
import time

KERNEL = 1 << 63
LEAST_SHARE = 0.5
TRACED = "Traced with strace, which slows the server: nothing here is a speed, and no speed may be taken from this run."
BYTES = {"read", "readv", "pread64", "preadv", "preadv2", "recvfrom", "recvmsg", "recvmmsg", "recv", "write", "writev", "pwrite64",
         "pwritev", "pwritev2", "sendto", "sendmsg", "sendmmsg", "send", "sendfile", "sendfile64", "splice", "tee", "vmsplice",
         "copy_file_range"}
CALL = re.compile(r"(\d+) +(\w+)\((.*)")
RESUMED = re.compile(r"(\d+) +<\.\.\. (\w+) resumed>(.*)")
RESULT = re.compile(r"\)\s+= (-?\d+|0x[0-9a-f]+|\?)(?:<.*>)?(?: (E[A-Z0-9]+)\b.*)?(?: \([^()]*\))?$")
DESCRIPTOR = re.compile(r"\b\d+<((?:[A-Za-z0-9_-]+:\[[^\]]*\])|[^>]*)>")


def samples(text):
    for block in re.split(r"\n\s*\n", text):
        lines = [l for l in block.splitlines() if l.strip()]
        if len(lines) < 2 or not lines[0].strip().rstrip(":").isdigit():
            continue
        frames = []
        for line in lines[1:]:
            address, _, rest = line.strip().partition(" ")
            symbol, _, where = rest.rpartition(" (")
            try:
                kernel = int(address, 16) >= KERNEL
            except ValueError:
                continue
            frames.append((symbol.strip() or "[unknown]", where.rstrip(")"), kernel))
        if frames:
            yield int(lines[0].strip().rstrip(":")), frames


def summary(text):
    total = kernel = chained = count = 0
    symbols, callers, calls, stacks = (collections.Counter(), collections.defaultdict(collections.Counter),
                                       collections.Counter(), collections.Counter())
    for period, frames in samples(text):
        count += 1
        total += period
        symbol, where, in_kernel = frames[0]
        symbols[symbol, where, in_kernel] += period
        chained += len(frames) > 1
        stacks[";".join(f"{s} ({os.path.basename(w)})" for s, w, _ in reversed(frames))] += period
        if in_kernel:
            kernel += period
            above = [s for s, _, k in frames[1:] if k]
            user = next((f"{s} ({os.path.basename(w)})" for s, w, k in frames if not k), None)
            callers[symbol][" < ".join(above + ([user] if user else []))] += period
            calls[next((s for s in above + [symbol] if s.startswith("__arm64_sys_") or s.startswith("__arm64_compat_sys_")),
                       "none seen in the call graph")] += period

    def share(n):
        return round(n * 100 / total, 2)

    if not total:
        return None, stacks
    top = [s for (s, _, k), _ in symbols.most_common() if k][:10]
    return {
        "samples": count, "user_percent": share(total - kernel), "kernel_percent": share(kernel),
        "samples_with_a_call_graph_percent": round(chained * 100 / count, 2),
        "symbols": [{"percent": share(n), "symbol": s, "in": w, "kernel": k} for (s, w, k), n in symbols.most_common()
                    if n * 100 / total >= LEAST_SHARE],
        "kernel_by_system_call": [{"percent": share(n), "call": s} for s, n in calls.most_common() if share(n) >= 0.1],
        "callers_of_top_kernel_symbols": [
            {"symbol": s, "percent": share(sum(callers[s].values())),
             "callers": [{"percent": share(n), "chain": c or "none seen"} for c, n in callers[s].most_common(6)]} for s in top],
    }, stacks


def text_of(title, r):
    lines = [title, "", f"user code {r['user_percent']}%, kernel {r['kernel_percent']}%, of {r['samples']} samples; "
             f"{r['samples_with_a_call_graph_percent']}% of the samples have a call graph", "",
             f"Symbols with {LEAST_SHARE}% or more, by the CPU time in the symbol itself", ""]
    lines += [f"{s['percent']:6.2f}%  {s['symbol']}  [{s['in']}]" for s in r["symbols"]]
    lines += ["", "Kernel time by the system call it was in", ""]
    lines += [f"{c['percent']:6.2f}%  {c['call']}" for c in r["kernel_by_system_call"]]
    lines += ["", "Callers of the top kernel symbols, nearest first, ending with the user code's innermost frame", ""]
    for s in r["callers_of_top_kernel_symbols"]:
        lines.append(f"{s['percent']:6.2f}%  {s['symbol']}")
        lines += [f"    {c['percent']:6.2f}%  {c['chain']}" for c in s["callers"]]
    return "\n".join(lines) + "\n"


def record(path, title, pids, work, run):
    data = f"{work}/perf.data"
    perf = subprocess.Popen(["perf", "record", "-N", "-F", "999", "-g", "-o", data, "-p", ",".join(map(str, pids))],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    result = run()
    perf.send_signal(signal.SIGINT)
    recorded = perf.communicate()[1]
    script = subprocess.run(["perf", "script", "-i", data, "--no-inline", "-F", "period,ip,sym,dso"], capture_output=True, text=True,
                            errors="replace")
    text = subprocess.run(["c++filt"], input=script.stdout, capture_output=True, text=True).stdout or script.stdout
    found, stacks = summary(text)
    os.remove(data)
    if found is None or "error" in result:
        with open(f"{path}.failed.txt", "w") as f:
            f.write(f"{title}\nno profile: {result.get('error', 'no samples')}\n{recorded}\n{script.stderr[-3000:]}\n{text[:3000]}\n")
        return
    with open(f"{path}.symbols.json", "w") as f:
        json.dump({"title": title, **found}, f, indent=1)
    with open(f"{path}.symbols.txt", "w") as f:
        f.write(text_of(title, found))
    with gzip.open(f"{path}.stacks.gz", "wt") as f:
        f.writelines(f"{s} {n}\n" for s, n in stacks.most_common())


def kind(descriptor, port):
    if descriptor.startswith("/"):
        return "file"
    if descriptor.startswith("pipe:"):
        return "pipe"
    if descriptor.startswith("TCP"):
        local = descriptor.split("[", 1)[1].split("->")[0].rstrip("]")
        return "client's socket" if local.endswith(f":{port}") else "upstream's socket"
    if descriptor.startswith("UDP"):
        return "UDP socket"
    return re.split(r"[:\[]", descriptor)[0] or "other"


def system_calls(lines, port):
    begun, found = {}, {}
    for line in lines:
        line = line.rstrip("\n")
        if m := RESUMED.match(line):
            pid, name, rest = m.groups()
            args = begun.pop((pid, name), "") + rest
        elif m := CALL.match(line):
            pid, name, args = m.groups()
            if args.endswith("<unfinished ...>"):
                begun[pid, name] = args[:-len("<unfinished ...>")]
                continue
        else:
            continue
        result = RESULT.search(args)
        if not result:
            continue
        on = ""
        if name in BYTES:
            fds = [kind(d, port) for d in DESCRIPTOR.findall(args[:result.start()])]
            if name.startswith("sendfile") and len(fds) > 1:
                on = f"{fds[1]} to {fds[0]}"
            elif name in ("splice", "tee", "copy_file_range") and len(fds) > 1:
                on = f"{fds[0]} to {fds[1]}"
            elif fds:
                on = fds[0]
        entry = found.setdefault((name, on), {"calls": 0, "returned": 0, "bytes": 0, "errors": collections.Counter()})
        entry["calls"] += 1
        if result[2]:
            entry["errors"][result[2]] += 1
        elif name in BYTES and result[1].isdigit():
            entry["returned"] += 1
            n = int(result[1])
            entry["bytes"] += sum(map(int, re.findall(r"msg_len=(\d+)", args)[:n])) if name.endswith("mmsg") else n
    return found


def attached(pids):
    for pid in pids:
        for task in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{task}/status") as f:
                if re.search(r"^TracerPid:\s+0$", f.read(), re.M):
                    return False
    return True


def trace(path, title, pids, work, port, run):
    out = f"{work}/strace.out"
    strace = subprocess.Popen(["strace", "-f", "-v", "-s", "0", "-yy", "-o", out] + [a for p in pids for a in ("-p", str(p))],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 5
    while not (ready := attached(pids)) and time.time() < deadline and strace.poll() is None:
        time.sleep(0.05)
    result = run() if ready else {"error": "strace did not attach"}
    strace.send_signal(signal.SIGINT)
    said = strace.communicate()[1]
    found = {}
    if os.path.exists(out):
        with open(out, errors="replace") as f:
            found = system_calls(f, port)
        os.remove(out)
    requests = result.get("requests")
    if "error" in result or not requests or not found:
        with open(f"{path}.failed.txt", "a") as f:
            f.write(f"{title}\nno system calls: {result.get('error', 'no requests or no calls')}\n{said[-3000:]}\n")
        return
    rows = [{"call": name, "on": on, "per_request": round(e["calls"] / requests, 4),
             "mean_bytes_returned": round(e["bytes"] / e["returned"], 1) if e["returned"] else None,
             "bytes_per_request": round(e["bytes"] / requests, 1) if name in BYTES else None,
             "errors_per_request": {k: round(n / requests, 4) for k, n in e["errors"].items()}}
            for (name, on), e in sorted(found.items(), key=lambda kv: -kv[1]["calls"])]
    note = (f"{TRACED} {requests} requests. The calls of connections' starts and of answers still under way at the end are counted too. "
            "Means leave out the calls that returned an error. The bytes of sendmmsg and recvmmsg are those of all their messages.")
    with open(f"{path}.syscalls.json", "w") as f:
        json.dump({"title": title, "note": note, "requests": requests, "calls": rows}, f, indent=1)
    with open(f"{path}.syscalls.txt", "w") as f:
        f.write(f"{title}\n{note}\n\n{'per request':>12} {'mean bytes':>12} {'bytes/request':>14}  call, on what, errors per request\n")
        for r in rows:
            mean, each = ("" if r[k] is None else r[k] for k in ("mean_bytes_returned", "bytes_per_request"))
            errors = ", ".join(f"{k} {n}" for k, n in r["errors_per_request"].items())
            f.write(f"{r['per_request']:12.4f} {mean:>12} {each:>14}  {r['call']}{' on ' + r['on'] if r['on'] else ''}"
                    f"{'  (' + errors + ')' if errors else ''}\n")
