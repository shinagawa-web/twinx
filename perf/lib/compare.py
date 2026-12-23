"""Summarizes one run's measurements in Markdown.

    python3 perf/lib/compare.py perf/results/aarch64/v0.4.0.json [--limit 60000]

It starts with the scenarios with errors, then in how many scenarios twinx is better, the same
or worse in each of MEASURES, the scenarios furthest from nginx in each, and a table a group
with all of them for each scenario. Each cell holds nginx / twinx, from
the same run; the errors have the base between them, if there was one. With --limit, whole tables are left out,
the folded ones first, until the summary has no more characters than that, and it names them.

Where the run measured another twinx too, the base, what changed from it comes before the
comparison with nginx, and is left out last. A difference is a change only when it is larger than
the largest one of --noise (perf/lib/noise.py), by default noise.json in perf/results/<arch>/.
"""

import argparse
import json
from pathlib import Path

NAMES = ("nginx", "twinx")
PAIR = ("base", "twinx")
RESULTS = Path(__file__).resolve().parent.parent / "results"
P99_NOTE = ("p99 uncorrected is of the requests as they were timed; corrected is after wrk added, for each slow answer, "
            "the requests its connection would have sent while it waited (coordinated omission).")
MEASURES = (("rps", "requests per second", 0, True), ("p50_ms", "p50 ms", 2, False), ("p99", "p99 ms", 2, False),
            ("cpu_ms_per_1k_requests", "CPU ms per 1000 requests", 1, False), ("peak_rss_mb", "peak memory MB", 1, False))
SAME = 0.05
STAND_OUT = 5


def fmt(v, digits=0):
    if v is None:
        return "–"
    return f"{v:,.{digits}f}"


def pair(s, key, digits=0):
    return " / ".join(fmt(s["servers"][n]["median"].get(key), digits) for n in NAMES)


def share(s, part, whole):
    """part as a percentage of whole, for each server."""
    cells = []
    for n in NAMES:
        m = s["servers"][n]["median"]
        cells.append(f"{m[part] / m[whole] * 100:.0f}%" if m.get(whole) and m.get(part) is not None else "–")
    return " / ".join(cells)


def error_count(server):
    keys = ("socket_errors", "bad_status")
    if "error_sums" in server:
        return sum(server["error_sums"][k] for k in keys)
    return sum(r.get(k) or 0 for r in server["runs"] for k in keys)


def errors(s, names):
    cells = []
    for n in names:
        server = s["servers"][n]
        cells.append((fmt(error_count(server)) if server["median"] else "–")
                     + (" (died)" if server["median"].get("died") else ""))
    return " / ".join(cells)


def p99(s, corrected):
    if s.get("tool", "wrk") == "wrk" and s["kind"] != "first":
        return pair(s, "p99_ms" if corrected else "p99_uncorrected_ms", 2)
    return "– / –" if corrected else pair(s, "p99_ms", 2)


def state(s, key, digits=0):
    """What was noted of each server before the load."""
    return " / ".join(fmt(s["servers"][n].get(key), digits) for n in NAMES)


def change(s, name, than, key="cpu_ms_per_1k_requests"):
    """How much more one server takes of key than another."""
    a, b = (s["servers"][n]["median"].get(key) for n in (name, than))
    return f"{(a / b - 1) * 100:+.0f}%" if a is not None and b else "–"


def median(s, name):
    return s["servers"].get(name, {}).get("median", {})


def is_corrected(s, names=NAMES):
    """Whether only wrk's corrected p99 is there for both servers."""
    return (s.get("tool", "wrk") == "wrk" and s["kind"] != "first"
            and any(median(s, n).get("p99_uncorrected_ms") is None for n in names))


def values(s, key, names=NAMES, corrected=False):
    """A measure of both servers. A server that answered nothing has no latency."""
    if key == "p99":
        key = "p99_ms" if corrected or is_corrected(s, names) or s.get("tool", "wrk") != "wrk" or s["kind"] == "first" else "p99_uncorrected_ms"
    medians = [median(s, n) for n in names]
    return [None if key.startswith("p") and key.endswith("_ms") and m.get("rps") == 0 else m.get(key) for m in medians]


def ratio(s, key):
    """twinx over nginx, as it is shown."""
    a, b = values(s, key)
    return round(b / a, 2) if a and b is not None else None


def difference(before, after):
    """How much more after is than before, in percent, as it is shown."""
    return round((after / before - 1) * 100, 1) + 0.0 if before and after is not None else None


def cpu_model(results, s):
    """The CPU model a scenario was measured on: each group has a runner of its own."""
    machines = results.get("machines") or {}
    return (machines.get(s.get("group")) or machines.get("scenarios") or results["machine"])["cpu"]


def largest_noise(results, s, key, noise):
    """The largest difference of a scenario's measure without a change of twinx, if it is known for this run."""
    known = noise["scenarios"].get(s["name"]) if noise else None
    if not known or not s.get("definition") or known["definition"] != s["definition"] or noise["cpu"] != cpu_model(results, s):
        return None
    if key == "p99" and known["p99_corrected"] != is_corrected(s, PAIR):
        return None
    return known["measures"][key]["largest"]


def verdict(results, s, key, more_is_better, noise):
    found, largest = difference(*values(s, key, PAIR)), largest_noise(results, s, key, noise)
    if found is None or largest is None:
        return "not known"
    if abs(found) <= largest:
        return "no change"
    return "better" if (found > 0) == more_is_better else "worse"


def base_cell(results, s, key, digits, more_is_better, noise):
    a, b = values(s, key, PAIR)
    if a is None and b is None:
        return "–"
    found, largest = difference(a, b), largest_noise(results, s, key, noise)
    text = f"{fmt(a, digits)} → {fmt(b, digits)}" + (f" ({found:+.1f} %)" if found is not None else "")
    judged = verdict(results, s, key, more_is_better, noise)
    if judged in ("better", "worse"):
        text = f"**{text} {judged}**"
    return (text + (f" ±{largest:.1f} %" if largest is not None else " ±?" if found is not None else "")
            + (" †" if key == "p99" and is_corrected(s, PAIR) else ""))


def base_counts(results, noise):
    verdicts = ("better", "no change", "worse", "not known")
    rows = []
    for key, label, _, more_is_better in MEASURES:
        found = [verdict(results, s, key, more_is_better, noise) for s in results["scenarios"]]
        rows.append([label] + [str(found.count(v)) for v in verdicts])
    return ["Measure", *verdicts], rows


def has_errors(s, names=NAMES):
    return any(error_count(s["servers"][n]) or median(s, n).get("died") for n in names if n in s["servers"])


def cell(s, key, digits):
    a, b = values(s, key)
    if a is None and b is None:
        return "–"
    r = ratio(s, key)
    return (f"{fmt(a, digits)} / {fmt(b, digits)}" + (f" ({r:.2f}×)" if r is not None else "")
            + (" †" if key == "p99" and is_corrected(s) else ""))


def named(s, names=NAMES):
    return s["name"] + (" ⚠" if has_errors(s, names) else "")


def counts(scenarios):
    rows = []
    for key, label, _, more_is_better in MEASURES:
        ratios = [r for s in scenarios if (r := ratio(s, key)) is not None]
        above = sum(r > 1 + SAME for r in ratios)
        below = sum(r < 1 - SAME for r in ratios)
        better, worse = (above, below) if more_is_better else (below, above)
        rows.append([label, str(better), str(len(ratios) - above - below), str(worse), str(len(scenarios) - len(ratios))])
    return ["Measure", "twinx better", "within 5%", "twinx worse", "not given"], rows


def stand_out(scenarios):
    rows = []
    for key, label, _, more_is_better in MEASURES:
        found = sorted(((r, named(s)) for s in scenarios if (r := ratio(s, key)) is not None), key=lambda f: f[0])
        low = [f for f in found if f[0] < 1 - SAME][:STAND_OUT]
        high = [f for f in reversed(found) if f[0] > 1 + SAME][:STAND_OUT]
        worst, best = (low, high) if more_is_better else (high, low)
        rows.append([label] + ["<br>".join(f"{r:.2f}× {name}" for r, name in side) or "–" for side in (worst, best)])
    return ["Measure", "worst", "best"], rows


def workers_rows(scenarios, names, called):
    """A row for each server of each scenario with workers, beside the one that is the same on 1 CPU, if any."""
    rows = []
    for s in (s for s in scenarios if s.get("workers", 1) > 1):
        alone = next((a for a in scenarios if a.get("scales_to") == s["name"]), None)
        for n in names:
            two, one = median(s, n), median(alone, n) if alone else {}
            times = f"{two['rps'] / one['rps']:.2f}×" if one.get("rps") and two.get("rps") is not None else "–"
            cpu, busiest = two.get("cpu_percent"), two.get("busiest_worker_percent")
            rows.append([s["name"], called[n], fmt(one.get("rps")), fmt(two.get("rps")), times,
                         f"{fmt(cpu)}% of {s['workers'] * 100}%" if cpu is not None else "–",
                         f"{fmt(busiest, 1)}%" if busiest is not None else "–"])
    return rows


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "".join("| " + " | ".join(r) + " |\n" for r in lines) + "\n"


def fit(parts, limit, last=()):
    """The parts, of (title, text, folded), in one text, without as many as it takes to be within limit.
    Those with a title in last are left out after all the others."""
    left_out = []

    def text():
        shown = "".join(body for title, body, folded in parts if not folded and title not in left_out)
        kept = "".join(body for title, body, folded in parts if folded and title not in left_out)
        note = (f"Left out, to stay within {limit:,} characters: {'; '.join(left_out)}. The summary of the workflow run has them.\n\n"
                if left_out else "")
        return shown + note + (f"<details><summary>Everything else that was recorded</summary>\n\n{kept}</details>\n" if kept else "")

    removable = ([title for title, _, folded in reversed(parts) if folded]
                 + [title for title, _, folded in reversed(parts) if title and not folded])
    removable.sort(key=lambda title: title in last)
    while limit and len(text()) > limit and removable:
        left_out.append(removable.pop(0))
    return text()


def main(path, limit=None, noise_path=None):
    now = json.load(open(path))
    labels = now.get("labels", {})
    has_base = any("base" in s["servers"] for s in now["scenarios"])
    measured = ("nginx", "base", "twinx") if has_base else NAMES
    called = {n: labels.get(n, n) + (" (base)" if n == "base" else "") for n in measured}
    order = " / ".join(labels.get(n, n) for n in NAMES)
    m = now["machine"]
    load = [s for s in now["scenarios"] if s["kind"] == "load"]
    memory = [s for s in now["scenarios"] if s["kind"] == "memory"]
    slow = [s for s in now["scenarios"] if s["kind"] == "slow"]

    parts = [["", "", False]]

    def part(title, folded=False):
        parts.append([title, f"#### {title}\n\n", folded])

    def put(text=""):
        parts[-1][1] += text + "\n"

    def put_table(header, rows):
        parts[-1][1] += table(header, rows)

    put(f"### {now['tag']} on {m['arch']}\n")
    put(f"{now['nginx']}; {m['cpu'] or 'CPU model not reported'}; servers on CPUs {m['server_cpus']}"
        + (" (a CPU for each worker in the scenarios with more, and the load on the others)" if any(s.get("workers") for s in now["scenarios"]) else "") + ", "
        f"load on {m['load_cpus']}; median of {now['rounds']} rounds of {now['seconds']} s unless a scenario says otherwise. "
        f"Each cell is {order}"
        + (f"; {called['base']} was measured in the same rounds" if has_base else "") + ".\n")
    failed = [(s["name"], called[n], e) for s in now["scenarios"] for n in measured
              for e in median(s, n).get("errors", [])]
    trouble = [f"{n}: {len(now['panics'][n])} panics, {now['restarts'][n]} restarts"
               for n in measured if now["panics"].get(n) or now["restarts"].get(n)]
    put(("Trouble: " + "; ".join(trouble)) if trouble else "No panics, no restarts.")
    put()

    missing = [(s["name"], called[n], s["servers"][n]["not_measured"])
               for s in now["scenarios"] for n in measured if "not_measured" in s["servers"].get(n, {})]
    if failed:
        part("Rounds that gave no result")
        put_table(["Scenario", "server", "why"], [[a, b, " ".join(e.split()).replace("|", "\\|")] for a, b, e in failed])
    if missing:
        part("Not measured")
        put("Servers that did not start with the scenario's configuration, or did not answer as they should.\n")
        put_table(["Scenario", "server", "why"],
                  [[a, b, " ".join(why.split()).replace("|", "\\|")] for a, b, why in missing])

    part("Errors")
    wrong = [s for s in now["scenarios"] if has_errors(s, measured)]
    if wrong:
        put("Socket errors and answers with a wrong status, added up over the rounds of each scenario"
            + (", of " + " / ".join(called.values()) if has_base else "") + ".\n")
        put_table(["Scenario", "errors"], [[s["name"], errors(s, measured)] for s in wrong])
    else:
        put("No errors in any scenario.\n")

    last = []
    if has_base:
        noise_path = noise_path or RESULTS / m["arch"] / "noise.json"
        noise = json.load(open(noise_path)) if Path(noise_path).exists() else None
        base, twinx = labels.get("base", "base"), labels.get("twinx", "twinx")
        part(f"Change from the base, {base} → {twinx}")
        last.append(parts[-1][0])
        put(f"In how many of the scenarios {twinx} is better or worse than {base}. A difference is a change only when it is "
            "larger than the largest one seen between two measurements of the same version in the scenario (±), and not known "
            "where that, or the measure itself, is not there. "
            + (f"The noise is from {noise['runs']} runs of {noise['version']} on {noise['cpu']}; it is not known for another "
               "CPU model or a scenario changed since." if noise else "No noise is recorded yet.") + "\n")
        put_table(*base_counts(now, noise))
        put("Each cell of the tables below is the base → twinx (the difference) ± the noise, ±? where it is not known; a change "
            "is in bold. More requests per second are better, and less of the others."
            + (" † marks the corrected p99, where not both have the uncorrected one."
               if any(is_corrected(s, PAIR) and values(s, "p99", PAIR) != [None, None] for s in now["scenarios"]) else "")
            + (" ⚠ marks a scenario with errors of either." if any(has_errors(s, PAIR) for s in now["scenarios"]) else "") + "\n")
        for group in dict.fromkeys(s.get("group") or "scenarios" for s in now["scenarios"]):
            part(f"Change from the base, group {group}")
            last.append(parts[-1][0])
            put_table(["Scenario"] + [label for _, label, _, _ in MEASURES],
                      [[named(s, PAIR)] + [base_cell(now, s, key, digits, more_is_better, noise)
                                           for key, _, digits, more_is_better in MEASURES]
                       for s in now["scenarios"] if (s.get("group") or "scenarios") == group])

    part("twinx against nginx, by measure")
    put("In how many of the scenarios twinx is better, within 5% of nginx, or worse; not given is where the scenario or "
        "the load generator has no such figure. More requests per second are better, and less of the others. "
        "Where the load generator or an upstream is the limit, requests per second do not show a difference.\n")
    put("p99 is the uncorrected one where both servers have it"
        + (", else, marked †, the corrected one" if any(is_corrected(s) and values(s, "p99") != [None, None] for s in now["scenarios"]) else "")
        + ". " + P99_NOTE + (" ⚠ marks a scenario with errors, whose figures may not be of what it is there for." if wrong else "") + "\n")
    put_table(*counts(now["scenarios"]))
    part("Furthest from nginx")
    put(f"For each measure, up to {STAND_OUT} scenarios on each side that are more than 5% from nginx, as twinx over nginx.\n")
    put_table(*stand_out(now["scenarios"]))

    if memory:
        part("Memory")
        put("Memory before the clients, its peak while they read or send slowly or are idle, and "
            f"{fmt(now.get('after_clients_seconds'))} s after all of them closed their connections; and how many of them were "
            "answered and kept.\n")
        put_table(["Scenario", "idle MB", "peak MB", "twinx over nginx", "after MB", "twinx over nginx, after", "answered"],
                  [[s["name"], state(s, "idle_rss_mb", 1), pair(s, "peak_rss_mb", 1),
                    change(s, "twinx", "nginx", "peak_rss_mb"),
                    pair(s, "after_rss_mb", 1), change(s, "twinx", "nginx", "after_rss_mb"),
                    pair(s, "clients_ok") + f" of {fmt(s['servers']['nginx']['median'].get('clients'))}"] for s in memory])

    latency = [s for s in now["scenarios"] if s["kind"] in ("beside", "first")]
    if latency:
        part("Latency")
        put("Of requests beside another load, or of the first byte on a connection of its own. " + P99_NOTE + "\n")
        put_table(["Scenario", "p50 ms", "p99 ms, uncorrected", "p99 ms, corrected", "longest ms"],
                  [[s["name"], pair(s, "p50_ms", 2), p99(s, False), p99(s, True), pair(s, "max_ms", 2)] for s in latency])

    workers = workers_rows(now["scenarios"], measured, called)
    if workers:
        part("Workers")
        put("What a second CPU and a second worker give, where the scenario is measured with one of each too, with the load on "
            "the same number of CPUs; and the busiest worker's share of the CPU time of all of them, 50% being an even split for 2.\n")
        put_table(["Scenario", "server", "rps on 1 CPU", "rps on 2 CPUs", "times as many", "CPU used on 2", "busiest worker"], workers)

    for group in dict.fromkeys(s.get("group") or "scenarios" for s in now["scenarios"]):
        part(f"Group {group}")
        put_table(["Scenario"] + [label for _, label, _, _ in MEASURES],
                  [[named(s)] + [cell(s, key, digits) for key, _, digits, _ in MEASURES]
                   for s in now["scenarios"] if (s.get("group") or "scenarios") == group])

    part("Throughput and latency", folded=True)
    put("Beside what the tables of the groups have. " + P99_NOTE + "\n")
    put_table(["Scenario", "MB/s", "p90 ms", "p99 ms, uncorrected", "p99 ms, corrected", "max ms"],
              [[s["name"], pair(s, "mb_per_s", 1), pair(s, "p90_ms", 2), p99(s, False), p99(s, True), pair(s, "max_ms", 0)] for s in load])

    part("CPU and memory", folded=True)
    put("CPU % is of one CPU; system is the share of the CPU time spent in the kernel.\n")
    put_table(["Scenario", "CPU %", "system", "idle MB", "growth MB", "idle threads", "peak threads"],
              [[s["name"], pair(s, "cpu_percent", 0), share(s, "system_seconds", "cpu_seconds"), state(s, "idle_rss_mb", 1),
                pair(s, "rss_growth_mb", 1), state(s, "idle_threads"), pair(s, "peak_threads")]
               for s in now["scenarios"] if s["kind"] != "memory"])

    proxy = [s for s in load if s.get("upstream") or s.get("accepts")]
    if proxy:
        part("Proxying", folded=True)
        put("How many connections to the upstreams a request took, and where the upstream is loaded directly "
            "too, how much later the answers came through each server. The direct runs happen between the others, so a few tenths of a millisecond either way, "
            "below zero included, is noise.\n")
        rows = []
        for s in proxy:
            d = s.get("direct_load") or (s["direct"]["median"] if isinstance(s.get("direct"), dict) else {})
            added = lambda key: " / ".join(
                fmt(s["servers"][n]["median"][key] - d[key], 2) if d.get(key) is not None
                and s["servers"][n]["median"].get(key) is not None else "–" for n in NAMES)
            rows.append([s["name"], fmt(d.get("rps")), f"{fmt(d.get('p50_ms'), 2)} / {fmt(d.get('p99_ms'), 2)}",
                         added("p50_ms"), added("p99_ms"), pair(s, "upstream_connections_per_request", 3)])
        put_table(["Scenario", "direct rps", "direct p50 / p99 ms, corrected", "added p50 ms", "added p99 ms, corrected",
                   "upstream connections per request"], rows)

    if slow:
        part("Slow clients", folded=True)
        put("Ordinary requests while the slow connections are held open, and how many of those the server kept.\n")
        rows = []
        for s in slow:
            # Without them: the load scenario with the same requests, measured on its own.
            base = next((b for b in load if b["path"] == s["path"] and b["connections"] == s["connections"]
                         and not b.get("close") and not b.get("reload") and not b.get("log")), None)
            rows.append([s["name"], pair(base, "rps") if base else "–", pair(s, "rps"),
                         p99(base, False) if base else "–", p99(s, False),
                         p99(base, True) if base else "–", p99(s, True),
                         pair(s, "slow_kept_open") + f" of {fmt(s['servers']['nginx']['median'].get('slow_connected'))}"])
        put_table(["Scenario", "rps without them", "rps with them", "p99 ms without them, uncorrected",
                   "p99 ms with them, uncorrected", "p99 ms without them, corrected", "p99 ms with them, corrected",
                   "slow connections kept"], rows)

    part("Queues", folded=True)
    put("Peaks, sampled every 0.2 s on the server's side: connections waiting for accept, bytes received "
        "but not read yet (Recv-Q) and the connections holding them, bytes sent but not acknowledged yet "
        "(Send-Q); and what the run added to the namespace's listen queue overflows and retransmitted segments.\n")
    put_table(["Scenario", "listen backlog", "accept queue", "Recv-Q KB", "connections unread", "Send-Q KB", "listen overflows", "retransmits"],
              [[s["name"], state(s, "listen_backlog"), pair(s, "peak_accept_queue"), pair(s, "peak_recv_q_kb", 1), pair(s, "peak_connections_unread"),
                pair(s, "peak_send_q_kb", 0), pair(s, "listen_overflows"), pair(s, "retransmitted_segments")]
               for s in now["scenarios"]])

    print(fit(parts, limit, last), end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("results")
    parser.add_argument("--limit", type=int, help="the most characters the summary may have")
    parser.add_argument("--noise", help="the noise of each scenario, for the change from the base")
    args = parser.parse_args()
    if args.noise and not Path(args.noise).exists():
        parser.error(f"there is no {args.noise}")
    main(args.results, args.limit, args.noise)
