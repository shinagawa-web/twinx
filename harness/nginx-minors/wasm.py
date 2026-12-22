import json
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run

MODULES = {f"/etc/nginx/modules/ngx_{name}_module.so": [*b"\x7fELF", *bytes(60)] for name in ("http_geoip", "http_image_filter", "http_xslt_filter", "stream_geoip")}


def answers(command, *args):
    out = subprocess.run([*command, *map(str, args)], check=True, capture_output=True, text=True).stdout
    return {pathlib.Path(line.split("\t", 1)[0]).stem: json.loads(line.split("\t", 1)[1]) for line in out.splitlines()}


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: wasm.py <native at_nginx> <wasm package dir> [minor...]")
    native, pkg, only = sys.argv[1], sys.argv[2], set(sys.argv[3:])
    versions = [line.split()[0] for line in subprocess.run([native, "versions"], check=True, capture_output=True, text=True).stdout.splitlines()]
    versions = [v for v in versions if not only or v in only]
    cases = {path.stem: run.load(path) for path in sorted(run.CASES.glob("*.toml"))}
    work = pathlib.Path(tempfile.mkdtemp())
    certs = run.make_certs(work)
    paths = []
    requests = {}
    for name, data in cases.items():
        path = work / f"{name}.json"
        path.write_text(json.dumps({**MODULES, **run.case_files(name, data, certs)}))
        if data.get("mtime"):
            path.with_suffix(".mtime").write_text("".join(f"{file}\t{when}\n" for file, when in data["mtime"].items()))
        run.write_args(work, name, data)
        run.write_globals(work, name, data)
        run.write_taken(work, name, data)
        run.write_unresolved(work, name, data)
        paths.append(path)
        for i, r in enumerate(data.get("request", [])):
            asked = work / f"{name}.request{i}.json"
            asked.write_text(run.request_json(name, r, run.docroot_files(data.get("docroot", {}))))
            requests.setdefault(path, []).append(asked)
    wasm = ["node", str(run.HERE / "wasm.mjs"), pkg]
    differ = compared = explain_differ = 0
    for minor in versions:
        a, b = answers([native], "check", minor, "/cases", *paths), answers(wasm, "check", minor, "/cases", *paths)
        for name in cases:
            if a.get(name) != b.get(name):
                differ += 1
                print(f"DIFFER  {minor}  {name}\n  native: {json.dumps(a.get(name))}\n  wasm:   {json.dumps(b.get(name))}")
        a = {}
        for path, asked in requests.items():
            a.update(answers([native], "explain", minor, f"/cases/{path.stem}/nginx.conf", path, *asked))
        b = answers(wasm, "explain", minor, "/cases", *requests)
        labels = {asked.stem: run.request_label(path.stem, i, cases[path.stem]["request"][i]) for path, files in requests.items() for i, asked in enumerate(files)}
        for build, given in (("native", a), ("wasm", b)):
            if set(given) != set(labels):
                sys.exit(f"{minor}: {build} explained {len(given)} requests, not the {len(labels)} asked: {sorted(set(given) ^ set(labels))}")
        for name, label in labels.items():
            compared += 1
            if a[name] != b[name]:
                explain_differ += 1
                print(f"DIFFER  {minor}  {label}\n  native: {json.dumps(a[name])}\n  wasm:   {json.dumps(b[name])}")
        print(f"== {minor}: {len(cases)} cases checked, {len(labels)} requests of {len(requests)} cases explained")
    print(f"== {len(versions)} minors, {len(cases)} cases, {differ} check answers differ between native and wasm32")
    print(f"== {len(versions)} minors, {len(requests)} cases with requests, {compared} explain answers compared, {explain_differ} differ between native and wasm32")
    sys.exit(1 if differ or explain_differ else 0)


if __name__ == "__main__":
    main()
