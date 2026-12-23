"""Records how much each scenario differs between two measurements of the same version.

    python3 perf/lib/noise.py perf/results/aarch64/noise.json <result.json>...

The results are of runs in which the base and twinx were the same version, all on one CPU model.
For each scenario and each of compare.py's MEASURES it writes the difference of twinx from the
base in each run, in percent (null where a run has none), and the largest without its sign, which
compare.py takes as the least that a change has to exceed.
"""

import json
import sys

from compare import MEASURES, PAIR, cpu_model, difference, is_corrected, median, values


def only(found, what):
    if len(found) != 1 or not all(found):
        raise SystemExit(f"the results have to be of one {what}, not of {', '.join(sorted(str(f) for f in found)) or 'none'}")
    return found.pop()


def main(out, paths):
    results = [json.load(open(p)) for p in paths]
    version = only({r.get("labels", {}).get(n) for r in results for n in PAIR}, "version")
    cpu = only({cpu_model(r, s) for r in results for s in r["scenarios"]}, "CPU model")
    runs = [{s["name"]: s for s in r["scenarios"]} for r in results]
    scenarios = {}
    for name in dict.fromkeys(name for run in runs for name in run):
        found = [run.get(name) for run in runs]
        definition = only({s.get("definition") for s in found if s}, f"definition of {name}")
        corrected = any(is_corrected(s, PAIR) for s in found if s and all(median(s, n) for n in PAIR))
        measures = {}
        for key, *_ in MEASURES:
            differences = [difference(*values(s, key, PAIR, corrected)) if s else None for s in found]
            measures[key] = {"differences": differences,
                             "largest": max((abs(d) for d in differences if d is not None), default=None)}
        scenarios[name] = {"definition": definition, "p99_corrected": corrected, "measures": measures}
    with open(out, "w") as f:
        json.dump({"version": version, "cpu": cpu, "runs": len(results), "scenarios": scenarios}, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: perf/lib/noise.py <out.json> <result.json>...")
    main(sys.argv[1], sys.argv[2:])
