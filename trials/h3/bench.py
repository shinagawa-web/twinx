import json, os, re, shutil, subprocess, sys, time

SERVER_CPU, LOAD_CPUS, LOAD_THREADS = "0", "1-3", "3"
LOADS = {"1m": ("/static/1m.bin", 8, 1 << 20), "4k": ("/static/4k.bin", 32, 4096), "text": ("/return", 32, 3)}
CONF = """daemon off;
worker_processes 1;
pid {p}/nginx.pid;
error_log {p}/error.log warn;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{port} ssl;
        listen 127.0.0.1:{port} quic;
        http3 on;
        ssl_certificate /work/c.pem;
        ssl_certificate_key /work/k.pem;
        keepalive_requests 1000000000;
        quic_gso on;
        root {p}/html;
        location = /return {{ return 200 "ok\\n"; }}
        location /static/ {{ }}
    }}
}}
"""
CALLS = ["sendmsg", "sendmmsg", "recvmsg", "recvmmsg", "epoll_wait", "poll", "pread64", "read"]


MODES = {"async": [], "proto": ["proto"], "drive": ["drive"]}


def build(name):
    mode, _, gso = name.partition("-")
    if mode not in MODES or gso not in ("", "gso"):
        raise SystemExit(f"{name}: neither NAME=BINARY nor one of {', '.join(MODES)}, with -gso or without")
    features = ",".join(MODES[mode] + [gso] * bool(gso))
    here = os.path.dirname(os.path.abspath(__file__))
    subprocess.run(["cargo", "build", "--release", "--locked", "--features", features], cwd=here, check=True)
    binary = f"{here}/target/modes/{name}"
    os.makedirs(os.path.dirname(binary), exist_ok=True)
    return shutil.copy(os.environ.get("CARGO_TARGET_DIR", f"{here}/target") + "/release/h3-trial", binary)


def start(name, binary, port):
    p = f"/work/{name}"
    os.makedirs(f"{p}/conf", exist_ok=True)
    os.makedirs(f"{p}/logs", exist_ok=True)
    os.makedirs(f"{p}/html/static", exist_ok=True)
    for file, size in (("1m.bin", 1 << 20), ("4k.bin", 4096)):
        with open(f"{p}/html/static/{file}", "wb") as f:
            f.write(os.urandom(size))
    with open(f"{p}/conf/nginx.conf", "w") as f:
        f.write(CONF.format(p=p, port=port))
    log = open(f"{p}/stderr", "w")
    return subprocess.Popen(["taskset", "-c", SERVER_CPU, binary, "-p", p + "/", "-c", "conf/nginx.conf"], stderr=log).pid


def family(pid):
    found = [pid]
    for p in found:
        for t in os.listdir(f"/proc/{p}/task"):
            found += [int(c) for c in open(f"/proc/{p}/task/{t}/children").read().split()]
    return found


def cpu(pids):
    user = system = ran = 0
    for p in pids:
        fields = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
        user, system = user + int(fields[11]), system + int(fields[12])
        for t in os.listdir(f"/proc/{p}/task"):
            ran += int(open(f"/proc/{p}/task/{t}/schedstat").read().split()[0])
    return user, system, ran / 1000


def load(port, which, seconds):
    path, streams, size = LOADS[which]
    out = subprocess.run(["taskset", "-c", LOAD_CPUS, "h2load", "-t", LOAD_THREADS, "-c", "8", "-m", str(streams), "-D", str(seconds), "--h3",
                          f"https://127.0.0.1:{port}{path}"], capture_output=True, text=True, timeout=30).stdout
    done, good, failed = map(int, re.search(r"(\d+) done, (\d+) succeeded, (\d+) failed", out).groups())
    codes = int(re.search(r"status codes: (\d+) 2xx", out)[1])
    data = int(re.search(r"\((\d+)\) data", out)[1])
    packets = int(re.search(r"UDP datagram: \d+ sent, (\d+) received", out)[1])
    if failed or codes < done or data < done * size:
        raise SystemExit(f"{which}: {out}")
    return done, packets


def measure(pid, port, which, seconds):
    pids = family(pid)
    before, began = cpu(pids), time.monotonic()
    done, packets = load(port, which, seconds)
    took = time.monotonic() - began
    user, system, ran = (b - a for a, b in zip(before, cpu(pids)))
    share = user / max(1, user + system)
    return {"rps": done / seconds, "user": ran * share / done, "sys": ran * (1 - share) / done, "cpu": ran / done, "busy": ran / 1e6 / took, "packets": packets / done}


def calls(pid, port, which, seconds):
    events = ",".join(f"syscalls:sys_enter_{c}" for c in CALLS) + ",net:net_dev_queue"
    perf = subprocess.Popen(["perf", "stat", "-x,", "-e", events, "-p", ",".join(map(str, family(pid)))], stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    done, packets = load(port, which, seconds)
    perf.send_signal(2)
    counted = {m[2]: int(m[1]) / done for m in re.finditer(r"^(\d+),.*?(?:sys_enter_|net:)(\w+)", perf.communicate()[1], re.M)}
    return {**counted, "packets": packets / done}


def main():
    out, seconds, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    binaries = {}
    for arg in sys.argv[4:]:
        name, _, binary = arg.partition("=")
        binaries[name] = binary or build(name)
    os.makedirs("/work", exist_ok=True)
    subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout /work/k.pem -out /work/c.pem -days 2",
                   shell=True, check=True, capture_output=True)
    os.chmod("/work", 0o755)
    servers = {}
    for i, (name, binary) in enumerate(binaries.items()):
        servers[name] = (start(name, binary, 8500 + i), 8500 + i)
    time.sleep(1)
    results = []
    names = list(servers)
    for r in range(rounds + 1):
        turn = names[r % len(names):] + names[:r % len(names)]
        for which in LOADS:
            for name in turn:
                row = measure(*servers[name], which, seconds)
                if r:
                    results.append({"round": r, "load": which, "server": name, **row})
    counts = [{"load": which, "server": name, **calls(*servers[name], which, seconds)} for which in LOADS for name in names]
    with open(out, "w") as f:
        json.dump({"runs": results, "calls": counts}, f)


if __name__ == "__main__":
    main()
