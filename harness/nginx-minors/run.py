import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "cases"
EMERG = re.compile(r"\[emerg\] (.*?)(?: in /cases/[^ ]+:\d+)?$")
NGINX_LOOP = (
    'for d in /cases/*/; do '
    'nginx -t -c "${d}nginx.conf" > "${d}nginx-$1.out" 2>&1; '
    'echo $? > "${d}nginx-$1.rc"; '
    'done'
)


def nginx_message(output):
    for line in output.splitlines():
        m = EMERG.search(line)
        if m:
            return m.group(1)
    return None


def main():
    binary = sys.argv[1]
    only = set(sys.argv[2:])
    versions = [line.split() for line in subprocess.run([binary, "versions"], check=True, capture_output=True, text=True).stdout.splitlines()]
    if only:
        versions = [v for v in versions if v[0] in only]
    cases = {}
    for path in sorted(CASES.glob("*.toml")):
        data = tomllib.loads(path.read_text())
        unknown = set(data) - {"conf", "differs"}
        if unknown or "conf" not in data:
            sys.exit(f"{path.name}: needs conf, may have differs; unknown keys {sorted(unknown)}")
        cases[path.stem] = data
    work = pathlib.Path(tempfile.mkdtemp())
    work.chmod(0o777)
    for name, data in cases.items():
        (work / name).mkdir()
        (work / name).chmod(0o777)
        (work / name / "nginx.conf").write_text(data["conf"])
    failures = []
    for minor, tag in versions:
        image = "nginx:" + tag.removeprefix("release-")
        subprocess.run(["docker", "run", "--rm", "-v", f"{work}:/cases", image, "sh", "-c", NGINX_LOOP, "sh", minor], check=True)
        out = subprocess.run([binary, "check", minor] + [str(work / n / "nginx.conf") for n in cases], check=True, capture_output=True, text=True).stdout
        twinx = {pathlib.Path(line.split("\t", 1)[0]).parent.name: json.loads(line.split("\t", 1)[1]) for line in out.splitlines()}
        for name, data in cases.items():
            nginx_out = (work / name / f"nginx-{minor}.out").read_text()
            nginx_ok = (work / name / f"nginx-{minor}.rc").read_text().strip() == "0"
            answer = twinx[name]
            twinx_ok = not answer["refused"]
            nginx_said = nginx_message(nginx_out)
            twinx_said = (answer.get("error") or {}).get("message")
            if nginx_ok != twinx_ok:
                why = f"nginx {'accepts' if nginx_ok else 'refuses'}, twinx {'accepts' if twinx_ok else 'refuses'}"
            elif not nginx_ok and twinx_said and twinx_said != nginx_said:
                why = "both refuse with different messages"
            else:
                why = None
            expected = minor in data.get("differs", [])
            if why and not expected:
                failures.append(f"{name} at {minor} ({image}): {why}\n  nginx: {nginx_said or nginx_out.strip()}\n  twinx: {twinx_said}")
            elif expected and not why:
                failures.append(f"{name} at {minor} ({image}): nginx and twinx agree now; remove {minor} from differs")
            said = next((line.split("] ", 1)[-1] for line in nginx_out.splitlines() if "[warn]" in line or "[emerg]" in line), "")
            print(f"{'DIFF' if why else 'same'}{' (expected)' if why and expected else ''}  {minor}  {name}  {said}".rstrip())
    if failures:
        print("\n" + "\n".join(failures))
        sys.exit(1)
    print(f"\n{len(cases)} cases agree with nginx at {len(versions)} minors")


if __name__ == "__main__":
    main()
