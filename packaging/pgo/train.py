import gzip
import os
import random
import re
import signal
import socket
import subprocess
import sys
import time

WORK = "/work"
SECONDS = 2
LEAST = 500
ARTICLE = 40 << 10
PLAIN = "http://127.0.0.1:8080"
SECURE = "https://127.0.0.1:8443"
WORDS = """the a of to and in for with on from that this it is are was when after before each every server page order customer
invoice garden river market kitchen window letter train morning evening winter summer price table coffee bread harbour bridge
library teacher student doctor engine bicycle mountain village station ticket journey weather report account delivery address
opens closes arrives leaves carries writes reads sends finds keeps brings follows small large quiet early late green narrow""".split()
GZIP = ["Accept-Encoding: gzip"]
BROWSER = [
    "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language: en-US,en;q=0.9,ja;q=0.8",
    "Cache-Control: max-age=0",
    "DNT: 1",
    "Priority: u=0, i",
    "Referer: https://www.example.com/a/page/before/this/one?with=arguments",
    'Sec-CH-UA: "Chromium";v="140", "Not=A?Brand";v="24"',
    "Sec-CH-UA-Mobile: ?0",
    'Sec-CH-UA-Platform: "Linux"',
    "Sec-Fetch-Dest: document",
    "Sec-Fetch-Mode: navigate",
    "Sec-Fetch-Site: same-origin",
    "Upgrade-Insecure-Requests: 1",
    "Cookie: session=" + "0123456789abcdef" * 16,
]
LOADS = [
    ("a fixed answer", "wrk", PLAIN + "/return", [], ""),
    ("a static file", "wrk", PLAIN + "/static/4k.bin", [], "content-length: 4096"),
    ("a proxy with kept connections", "wrk", PLAIN + "/proxy", [], ""),
    ("a proxy with many headers", "wrk", PLAIN + "/headers", BROWSER, "x-runtime: 0.012345"),
    ("gzip", "wrk", PLAIN + "/gzip/page.html", GZIP, "content-encoding: gzip"),
    ("gzip, not kept", "wrk", PLAIN + "/gzip/page.html", GZIP + ["Range: none"], "content-encoding: gzip"),
    ("gunzip", "wrk", PLAIN + "/gunzip/article.html", [], f"size-download: {ARTICLE}\n"),
    ("a cache HIT", "wrk", PLAIN + "/cached", [], "x-cache-status: hit"),
    ("TLS", "wrk", SECURE + "/static/4k.bin", [], "content-length: 4096"),
    ("TLS handshakes", "wrk", SECURE + "/return", ["Connection: close"], ""),
    ("HTTP/2", "h2", SECURE + "/return", [], ""),
    ("HTTP/2 with a proxy", "h2", SECURE + "/headers", BROWSER, "x-runtime: 0.012345"),
    ("HTTP/3", "h3", SECURE + "/return", [], ""),
    ("HTTP/3, a static file", "h3", SECURE + "/static/4k.bin", [], "content-length: 4096"),
]
CURL = {"wrk": ("--http1.1", "1.1"), "h2": ("--http2", "2"), "h3": ("--http3-only", "3")}


def fail(message):
    sys.exit("pgo: " + message)


def run(command):
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=60)
    except subprocess.TimeoutExpired:
        fail(f"{command[0]} did not finish")
    return done.returncode, done.stdout


def with_headers(headers):
    return [part for header in headers for part in ("-H", header)]


def article():
    chosen = random.Random(2530)
    text = "<!DOCTYPE html>\n<title>Notes from the harbour</title>\n"
    while len(text) < ARTICLE:
        sentences = (" ".join(chosen.choices(WORDS, k=chosen.randint(6, 18))).capitalize() + "." for _ in range(chosen.randint(2, 6)))
        text += f"<p>{' '.join(sentences)}</p>\n"
    return text[:ARTICLE].encode()


def prepare():
    for name in ("twinx", "upstream"):
        for directory in ("logs", "html/static", "html/gzip", "html/gunzip"):
            os.makedirs(f"{WORK}/{name}/{directory}")
    with open(f"{WORK}/twinx/html/static/4k.bin", "wb") as file:
        file.write(bytes(range(256)) * 16)
    with open(f"{WORK}/twinx/html/gzip/page.html", "w") as file:
        file.write(" ".join(f"word{i * 7919 % 5000} <li>item {i}</li>" for i in range(1000))[:16 << 10])
    with open(f"{WORK}/twinx/html/gunzip/article.html.gz", "wb") as file:
        file.write(gzip.compress(article(), mtime=0))
    code, out = run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                     "-subj", "/CN=localhost", "-keyout", f"{WORK}/cert.key", "-out", f"{WORK}/cert.pem"])
    if code:
        fail("no certificate was made: " + out)


def errors_of(name):
    text = ""
    for path in (f"{WORK}/{name}/stderr", f"{WORK}/{name}/logs/error.log"):
        if os.path.exists(path):
            with open(path, errors="replace") as file:
                text += file.read()
    return text


def start(name, binary, port):
    with open(f"{WORK}/{name}/stderr", "wb") as stderr:
        server = subprocess.Popen([binary, "-p", f"{WORK}/{name}/", "-c", f"/pgo/{name}.conf", "-e", f"{WORK}/{name}/logs/error.log"],
                                  stdout=stderr, stderr=stderr)
    deadline = time.time() + 15
    while time.time() < deadline:
        if server.poll() is not None:
            fail(f"{name} did not start: {errors_of(name)[-2000:]}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return server
        except OSError:
            time.sleep(0.1)
    fail(f"{name} is not listening: {errors_of(name)[-2000:]}")


def stop(name, server):
    server.send_signal(signal.SIGTERM)
    try:
        code = server.wait(timeout=30)
    except subprocess.TimeoutExpired:
        fail(f"{name} did not stop")
    if code:
        fail(f"{name} ended with {code}: {errors_of(name)[-2000:]}")


def check(label, tool, url, headers, expected):
    option, version = CURL[tool]
    command = ["curl", "-sSk", "--max-time", "10", option, "-D", "-", "-o", "/dev/null", "-w", "\nsize-download: %{size_download}\n%{http_code} %{http_version}",
               *with_headers(headers), url]
    if "/cached" in url:
        run(command)
    code, out = run(command)
    if code or out.splitlines()[-1] != f"200 {version}" or expected not in out.lower() or \
            ("content-encoding:" in out.lower()) != ("content-encoding:" in expected):
        fail(f"{label}: a request was not answered as expected (curl ended with {code}):\n{out}")


def by_wrk(label, url, headers):
    code, out = run(["wrk", "-t", "2", "-c", "64", "-d", f"{SECONDS}s", *with_headers(headers), url])
    done = re.search(r"(\d+) requests in", out)
    if code or not done or "Socket errors" in out or "Non-2xx" in out:
        fail(f"{label}: wrk had failures (it ended with {code}):\n{out}")
    return int(done[1])


def by_h2load(label, tool, url, headers):
    code, out = run(["h2load", "-t", "2", "-c", "8", "-m", "32", "-D", str(SECONDS), *(["--h3"] if tool == "h3" else []),
                     *with_headers(headers), url])
    counts = re.search(r"requests: .*?(\d+) done, (\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", out)
    protocol = re.search(r"^Application protocol: (\S+)", out, re.M)
    if code or not counts or any(int(n) for n in counts.groups()[2:]) or not protocol or not protocol[1].startswith(tool):
        fail(f"{label}: h2load had failures (it ended with {code}):\n{out}")
    return int(counts[2])


def main(binary):
    prepare()
    upstream = start("upstream", "nginx", 8090)
    twinx = start("twinx", binary, 8080)
    for label, tool, url, headers, expected in LOADS:
        check(label, tool, url, headers, expected)
        requests = by_wrk(label, url, headers) if tool == "wrk" else by_h2load(label, tool, url, headers)
        if requests < LEAST:
            fail(f"{label}: only {requests} requests were answered")
        print(f"pgo: {label}: {requests} requests", flush=True)
    stop("twinx", twinx)
    if re.search(r"\[(alert|emerg|crit)\]|panicked", errors_of("twinx")):
        fail("twinx logged a failure: " + errors_of("twinx")[-2000:])
    stop("upstream", upstream)


main(sys.argv[1])
