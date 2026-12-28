import base64
import collections
import gzip
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "cases"
CERTS = {"/certs/cert.pem": "cert.pem", "/certs/key.pem": "key.pem"}
LOGGED = re.compile(r"\[(emerg|alert|crit|error|warn|notice)\] (?:\d+#\d+: )?(.*?)(?: in (/[^ ]+):(\d+))?$")
RETURN = re.compile(r'return\s+200\s+"([^"]*)"')
NGINX_LOOP = (
    'for d in /cases/*/; do '
    '[ "$(cat "${d}hostname" 2>/dev/null)" = "$2" ] || continue; '
    'if [ -d "${d}root" ]; then cp -r --preserve=timestamps "${d}root/." /; fi; '
    'g=$(cat "${d}globals" 2>/dev/null); '
    'nginx -t -c "${d}nginx.conf" $(cat "${d}args-$1" 2>/dev/null) ${g:+-g "$g"} >> "${d}nginx-$1.out" 2>&1; '
    'echo $? > "${d}nginx-$1.rc"; '
    'done'
)
START_LOOP = r'''
alive() {
  for f in /proc/[0-9]*/cmdline; do
    case "$(tr '\0' ' ' 2>/dev/null < "$f")" in nginx*) return 0;; esac
  done
  return 1
}
ready() {
  grep -qs "start worker processes$" "$1" || return 1
  sed -n 's/.*\] [0-9]*#[0-9]*: start \(.*\) \([0-9][0-9]*\)$/\2 \1/p' "$1" | while read -r pid name; do
    tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline" | grep -q "$name" && continue
    grep -q " $pid exited" "$1" && continue
    exit 1
  done
}
m=$1
shift
for d in "$@"; do
  [ "$(cat "${d}nginx-$m.rc")" = 0 ] || continue
  log="${d}start-$m.log"
  rm -f "$log" "${d}"*.sock
  if [ -d "${d}root" ]; then cp -r --preserve=timestamps "${d}root/." /; fi
  holder=
  if [ -f "${d}taken" ]; then
    rm -f "${d}held"
    perl -MIO::Socket::INET -e '
      my $held = shift;
      my @s = map { IO::Socket::INET->new(LocalAddr => "0.0.0.0", LocalPort => $_, Listen => 1, ReuseAddr => 1) or die "port $_: $!\n" } @ARGV;
      open my $f, ">", $held or die "$held: $!\n";
      close $f;
      sleep;
    ' "${d}held" $(cat "${d}taken") &
    holder=$!
    i=0
    while [ ! -e "${d}held" ]; do
      kill -0 $holder 2>/dev/null && [ $i -lt 100 ] || { echo "$d: could not hold the port" >&2; exit 1; }
      sleep 0.05
      i=$((i + 1))
    done
  fi
  g=$(cat "${d}globals" 2>/dev/null)
  nginx -c "${d}nginx.conf" $(cat "${d}args-$m" 2>/dev/null) -g "$g error_log $log notice;" >> "${d}start-$m.out" 2>&1 &
  launcher=$!
  how=timeout last=-1 still=0 seen=0 i=0
  while [ $i -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
    if ready "$log"; then
      seen=$((seen + 1))
      [ $seen -lt 2 ] || { how=workers; break; }
      continue
    fi
    seen=0
    if ! kill -0 $launcher 2>/dev/null && ! alive; then how=exited; break; fi
    size=$(wc -c < "$log" 2>/dev/null || echo 0)
    if [ "$size" = "$last" ] && [ "$size" != 0 ] && ! grep -qs "start worker processes$" "$log"; then
      still=$((still + 1))
      [ $still -lt 4 ] || { how=settled; break; }
    else
      still=0
    fi
    last=$size
  done
  echo $how > "${d}start-$m.wait"
  nginx -c "${d}nginx.conf" ${g:+-g "$g"} -s stop > /dev/null 2>&1
  i=0
  while alive && [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
  wait $launcher 2>/dev/null || :
  if [ -n "$holder" ]; then kill $holder; wait $holder 2>/dev/null || :; fi
done
'''
STAMP = re.compile(r"^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d|nginx:) (\[\w+\]) (?:\d+#\d+: )?")
PID = re.compile(r"^(\[\w+\] (?:(?:start )?(?:worker|cache manager|cache loader|new binary) process|signal \d+ \(SIG[A-Z0-9]+\) received from) )\d+(?= exited\b|$)")
STOP = ("signal process started", "signal 15 (SIGTERM) received")
LOUD = ("warn", "error", "crit", "alert", "emerg")
MODELLED_NOTICES = re.compile(r'using the "[^"]*" event method|nginx/1\.\d+\.\d+|try again to bind\(\) after 500ms|start worker processes|start (?:worker|cache manager|cache loader) process <pid>|sched_setaffinity\(\): using cpu #\d+|using binary geo range base "[^"]*" in \S+:\d+')
MACHINE_DEPENDENT = {
    "resolver send() failed": re.compile(r"send\(\) failed \(\d+: [^)]*\) while resolving, resolver: "),
    "resolver recv() failed": re.compile(r"recv\(\) failed \(\d+: [^)]*\) while resolving, resolver: "),
    "worker_cpu_affinity mask count": re.compile(r'the number of "worker_processes" is not equal to the number of "worker_cpu_affinity" masks'),
    "listen socket option refused": re.compile(r"setsockopt\((?:SO_RCVBUF|SO_SNDBUF|SO_KEEPALIVE|TCP_KEEPIDLE|TCP_KEEPINTVL|TCP_KEEPCNT|SO_SETFIB|TCP_FASTOPEN|TCP_NODELAY|SO_ACCEPTFILTER|TCP_DEFER_ACCEPT)(?:, [^)]*)?\) (?:for )?.+ failed, ignored"),
    "listen backlog refused": re.compile(r"listen\(\) to .+, backlog -?\d+ failed, ignored"),
    "quic listen socket option refused": re.compile(r"setsockopt\((?:IP_RECVDSTADDR|IP_PKTINFO|IPV6_RECVPKTINFO|IP_MTU_DISCOVER|IP_DONTFRAG|IPV6_MTU_DISCOVER|IPV6_DONTFRAG)\) for .+ failed, ignored"),
}
REPEATED = re.compile(r".* could not be resolved \(3: Host not found\)")
HOST_INPUTS = "ulimit -Sn; nproc; id -u"
RLIMIT = re.compile(r"getrlimit\(RLIMIT_NOFILE\): (\d+):")
NGINX_VERSION = "nginx -V 2>&1; ldd \"$(command -v nginx)\" 2>&1 | grep -i -e pcre -e libc.so; dpkg-query -W libpcre2-8-0 libpcre3 2>&1; getent ahosts localhost 2>&1"
CASE_KEYS = {"args", "binary", "conf", "connect", "differs", "docroot", "files", "globals", "gzip", "hostname", "missing_dirs", "mtime", "reason", "request", "taken", "unresolved"}
HOST_NAME = re.compile(r"[\w.-]+")
ARGUMENT = re.compile(r"[\w./:-]+")
REQUEST_KEYS = {"method", "path", "host", "headers", "bare", "version", "unix", "sni", "resumed_hostname", "differs", "reason"}
CONNECT_KEYS = {"scheme", "address", "port", "tls", "preread", "sni", "send", "differs", "reason"}
CONNECT_SCHEMES = {"stream", "mail"}
NETWORK = "twinx-minors"
MODULE_HEADERS = 'for f in /etc/nginx/modules/*.so /usr/lib/nginx/modules/*.so; do echo "$f $(head -c 64 "$f" | base64 -w 0)"; done'
SUBNET = "172.30.0.0/24"
ADDR = "172.30.0.10"
CLIENT = "172.30.0.1"
NAMED_ADDR = "172.30.0.{}"
NAMED_FROM = 100
SHARDS = 4
VARIABLE = re.compile(r"\$(?:\{(\w+)\}|([1-9])|(\w+))")


def logged(output, name):
    found = []
    copies = collections.defaultdict(collections.Counter)
    kept = collections.Counter()
    for line in output.splitlines():
        m = LOGGED.search(line)
        if m:
            level, message, file, line_no = m.groups()
            if file:
                file = file.removeprefix(f"/cases/{name}/")
            said = (level, message, file, int(line_no) if line_no else None)
            copy = copies[line.startswith("nginx:")]
            copy[said] += 1
            if copy[said] > kept[said]:
                kept[said] += 1
                found.append(said)
    return found


def refusal(lines):
    for wanted in ("emerg", "error", "crit"):
        said = [tuple(rest) for level, *rest in lines if level == wanted]
        if said:
            return next((again for again in said if again[0] == said[0][0] and again[1]), said[0])
    return None


def placed(said, name):
    file = said.get("file")
    return (said["message"], file.removeprefix(f"/cases/{name}/") if file else file, said.get("line"))


def shown(said):
    message, file, line = said
    return f"{message} in {file}:{line}" if file else message


def details(name, nginx_ok, nginx_out, answer):
    lines = logged(nginx_out, name)
    found = []
    first = None if nginx_ok else refusal(lines)
    if first and answer["refused"]:
        error = answer.get("error")
        if not error:
            found.append(("message", shown(first), "refused with no message"))
        elif error["message"] == first[0] and placed(error, name)[1:] != first[1:]:
            found.append(("line", shown(first), shown(placed(error, name))))
    nginx_warned = [tuple(rest) for level, *rest in lines if level in ("alert", "error", "warn", "notice")]
    if first in nginx_warned:
        nginx_warned.remove(first)
    twinx_warned = [placed(w, name) for key in ("warnings", "conflicts", "ignored") for w in answer.get(key, [])]
    if nginx_warned != twinx_warned:
        nginx_count, twinx_count = collections.Counter(nginx_warned), collections.Counter(twinx_warned)
        if nginx_count == twinx_count:
            sides = [f"in the order {'; '.join(map(shown, warned))}" for warned in (nginx_warned, twinx_warned)]
        else:
            sides = ["; ".join(sorted(map(shown, only.elements()))) or "-" for only in (nginx_count - twinx_count, twinx_count - nginx_count)]
        found.append(("warnings", *sides))
    return found


def outcomes(nginx_rc, first, answer, found, name):
    nginx = "accepts" if nginx_rc == "0" else "refuses: " + shown(first) if first else f"refuses with no message, exit status {nginx_rc}"
    error = answer.get("error")
    twinx = "accepts" if not answer["refused"] else "refuses: " + shown(placed(error, name)) if error else "refuses with no message"
    for kind, nginx_side, twinx_side in found:
        if kind == "warnings":
            nginx += f"; warns: {nginx_side}" if nginx_side != "-" else ""
            twinx += f"; warns: {twinx_side}" if twinx_side != "-" else ""
    return nginx, twinx


def expected_difference(data, minor):
    return next(((d["nginx"], d["twinx"]) for d in data.get("differs", []) if minor in d["minors"]), None)


def other_difference(expected, nginx, twinx):
    return f"the difference is not the one in differs\n  nginx: {nginx}\n    expected: {expected[0]}\n  twinx: {twinx}\n    expected: {expected[1]}"


def check_differs(path, data):
    given = data.get("differs", [])
    if not isinstance(given, list) or not all(isinstance(d, dict) and set(d) == {"minors", "nginx", "twinx"} and isinstance(d["minors"], list) and d["minors"]
                                              and isinstance(d["nginx"], str) and isinstance(d["twinx"], str) and d["nginx"] != d["twinx"] for d in given):
        sys.exit(f"{path.name}: differs must be a list of tables with minors, a list, and the different texts nginx and twinx")
    minors = [m for d in given for m in d["minors"]]
    if not all(isinstance(m, str) and re.fullmatch(r"1\.\d+", m) for m in minors) or len(set(minors)) != len(minors):
        sys.exit(f"{path.name}: the minors of differs must be strings such as \"1.30\", each given once")


def start_lines(texts):
    copies = collections.defaultdict(list)
    for i, text in enumerate(texts):
        for line in text.splitlines():
            if any(cut in line for cut in STOP):
                break
            m = STAMP.match(line)
            if m:
                copies[i, line.startswith("nginx:")].append(f"{m.group(1)} {line[m.end():]}")
    most = collections.Counter()
    for lines in copies.values():
        most |= collections.Counter(PID.sub(r"\1<pid>", line) for line in lines)
    return sorted(most.elements())


def start_report(root, name, minor):
    d = root / name
    wait = d / f"start-{minor}.wait"
    if not wait.exists():
        return None
    texts = [(d / f).read_text(errors="replace") for f in (f"start-{minor}.out", f"start-{minor}.log") if (d / f).exists()]
    return wait.read_text().strip(), start_lines(texts)


def machine_dependent(message):
    return any(skip.match(message) for skip in MACHINE_DEPENDENT.values())


def start_compared(lines, name):
    found = []
    for line in lines:
        level, _, message = line.partition(" ")
        if (level.strip("[]") in LOUD or MODELLED_NOTICES.fullmatch(message)) and not machine_dependent(message):
            found.append(message.replace(f"/cases/{name}/", ""))
    return collections.Counter(found)


def repeated_once(counts):
    return collections.Counter({line: 1 if REPEATED.fullmatch(line) else n for line, n in counts.items()})


def start_diff(lines, answer, name):
    nginx = repeated_once(start_compared(lines, name))
    said = [(key, shown(placed(s, name))) for key in ("start", "warnings", "conflicts") for s in answer.get(key, []) if not machine_dependent(s["message"])]
    twinx = repeated_once(collections.Counter(line for key, line in said if key == "start" or not MODELLED_NOTICES.fullmatch(line)))
    return sorted((nginx - twinx).elements()), sorted((twinx - nginx).elements())


def host_inputs(said, logs):
    soft, cpus, uid = said.split()
    read = next((m.group(1) for text in logs if (m := RLIMIT.search(text))), None)
    return f"open_files={read or soft},cpus={cpus},root={'yes' if uid == '0' else 'no'}", read


def load(path):
    data = tomllib.loads(path.read_text())
    unknown = set(data) - CASE_KEYS
    if unknown or "conf" not in data:
        sys.exit(f"{path.name}: needs conf, may have {sorted(CASE_KEYS - {'conf'})}; unknown keys {sorted(unknown)}")
    for part in (data, *data.get("request", []), *data.get("connect", [])):
        check_differs(path, part)
    for minor, given in data.get("args", {}).items():
        if not re.fullmatch(r"1\.\d+", minor) or not isinstance(given, list) or not given or not all(isinstance(a, str) and ARGUMENT.fullmatch(a) for a in given):
            sys.exit(f"{path.name}: args {minor} must map a minor to a list of nginx arguments, each made of letters, digits and _ . / : -")
    if "globals" in data and not (isinstance(data["globals"], str) and data["globals"].strip() and "request" not in data and "connect" not in data):
        sys.exit(f"{path.name}: globals must be the non-empty text for nginx -g, on a case without request or connect")
    if "taken" in data and not (isinstance(data["taken"], list) and data["taken"] and all(type(p) is int and 0 < p < 65536 for p in data["taken"]) and "request" not in data and "connect" not in data):
        sys.exit(f"{path.name}: taken must be a list of the TCP ports another process holds, on a case without request or connect")
    if "unresolved" in data and not (isinstance(data["unresolved"], list) and data["unresolved"] and all(isinstance(n, str) and HOST_NAME.fullmatch(n) for n in data["unresolved"]) and "request" not in data and "connect" not in data):
        sys.exit(f"{path.name}: unresolved must be a list of the host names that do not resolve, on a case without request or connect")
    if "missing_dirs" in data and not (isinstance(data["missing_dirs"], list) and data["missing_dirs"] and all(isinstance(n, str) and re.fullmatch(r"(/[\w.-]+)+", n) for n in data["missing_dirs"]) and "request" not in data and "connect" not in data):
        sys.exit(f"{path.name}: missing_dirs must be a list of the absolute paths of directories the nginx container does not have, on a case without request or connect")
    if "hostname" in data and not (isinstance(data["hostname"], str) and HOST_NAME.fullmatch(data["hostname"]) and ADDR not in data["conf"] and all(c.get("address") == ADDR for c in data.get("connect", []))):
        sys.exit(f"{path.name}: hostname must be the host name of the nginx container, on a case without {ADDR} in conf and with that address in each connect")
    for name in [*data.get("files", {}), *data.get("binary", {}), *data.get("gzip", {})]:
        if not name.startswith("/") or name in CERTS:
            sys.exit(f"{path.name}: file {name} must be an absolute path other than {sorted(CERTS)}")
    placed = [*data.get("files", {}), *data.get("binary", {}), *data.get("gzip", {})]
    for name, text in data.get("docroot", {}).items():
        if not name.startswith("/") or name in CERTS or name.rstrip("/") in [p.rstrip("/") for p in placed] or not isinstance(text, str) or (name.endswith("/") and text):
            sys.exit(f"{path.name}: docroot {name} must be an absolute path apart from files, binary, gzip and {sorted(CERTS)}, with text, or ending in / with \"\" for a directory")
    for name, when in data.get("mtime", {}).items():
        if name not in [*data.get("files", {}), *data.get("binary", {}), *data.get("gzip", {})] or not isinstance(when, int):
            sys.exit(f"{path.name}: mtime {name} must name a file of the case and be an integer")
    for r in data.get("request", []):
        unknown = set(r) - REQUEST_KEYS
        if unknown or "path" not in r or r.get("version", "1.1") not in ("1.0", "1.1", "2", "3"):
            sys.exit(f"{path.name}: a request needs path, may have {sorted(REQUEST_KEYS - {'path'})}; unknown keys {sorted(unknown)}")
        if "unix" in r and not (isinstance(r["unix"], str) and r["unix"].endswith(".sock") and "/" not in r["unix"]):
            sys.exit(f"{path.name}: unix must be a socket file name ending in .sock, made in the case directory")
        if "bare" in r and not (isinstance(r["bare"], list) and all(isinstance(n, str) and n and ":" not in n for n in r["bare"]) and r.get("version") not in ("2", "3")):
            sys.exit(f"{path.name}: bare must be a list of header lines without a colon, on a request without version 2 or 3")
        if "sni" in r and not (isinstance(r["sni"], str) and r["sni"] and "unix" not in r and r.get("version") != "2") and not (r["sni"] is False and r.get("version") == "3"):
            sys.exit(f"{path.name}: sni must be a non-empty server name, on a request without unix or version 2, or false on version 3 for a handshake without a server name")
        if "resumed_hostname" in r and not (isinstance(r["resumed_hostname"], str) and r["resumed_hostname"] and "sni" in r and r.get("version") != "3"):
            sys.exit(f"{path.name}: resumed_hostname must be a non-empty server name, on a request with sni and without version 3")
        if r.get("version") == "3" and "unix" in r:
            sys.exit(f"{path.name}: a version 3 request goes over UDP and cannot have unix")
    for c in data.get("connect", []):
        unknown = set(c) - CONNECT_KEYS
        if unknown or c.get("scheme") not in CONNECT_SCHEMES or not isinstance(c.get("address"), str) or type(c.get("port")) is not int:
            sys.exit(f"{path.name}: a connect needs scheme (one of {sorted(CONNECT_SCHEMES)}), address and port, may have {sorted(CONNECT_KEYS - {'scheme', 'address', 'port'})}; unknown keys {sorted(unknown)}")
        if not isinstance(c.get("tls", False), bool) or not isinstance(c.get("preread", False), bool) or (c.get("tls") and c.get("preread")):
            sys.exit(f"{path.name}: tls and preread must be true or false, and not both true")
        if "sni" in c and not (isinstance(c["sni"], str) and c["sni"] and (c.get("tls") or c.get("preread"))):
            sys.exit(f"{path.name}: sni must be a non-empty server name, on a connect with tls = true or preread = true")
        if "send" in c and not (isinstance(c["send"], str) and c["send"] and not c.get("preread")):
            sys.exit(f"{path.name}: send must be a non-empty string, on a connect without preread")
        if c["scheme"] == "mail" and ("sni" in c or "send" in c or c.get("preread")):
            sys.exit(f"{path.name}: a mail connect cannot have sni, send or preread")
    return data


def make_certs(work):
    certs = work / "certs"
    certs.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-keyout", str(certs / "key.pem"), "-out", str(certs / "cert.pem")], check=True, capture_output=True)
    for f in certs.iterdir():
        f.chmod(0o644)
    return {path: (certs / name).read_text() for path, name in CERTS.items()}


def write_args(work, name, data):
    for minor, given in data.get("args", {}).items():
        (work / f"{name}.{minor}.args").write_text("".join(f"{a}\n" for a in given))


def write_globals(work, name, data):
    if "globals" in data:
        (work / f"{name}.globals").write_text(data["globals"])


def write_taken(work, name, data):
    if "taken" in data:
        (work / f"{name}.taken").write_text("".join(f"{p}\n" for p in data["taken"]))


def write_unresolved(work, name, data):
    if "unresolved" in data:
        (work / f"{name}.unresolved").write_text("".join(f"{n}\n" for n in data["unresolved"]))


def write_missing_dirs(work, name, data):
    if "missing_dirs" in data:
        (work / f"{name}.missing_dirs").write_text("".join(f"{n}\n" for n in data["missing_dirs"]))


def write_hostname(work, name, data):
    if "hostname" in data:
        (work / f"{name}.hostname").write_text(data["hostname"])


def case_files(name, data, certs):
    files = {f"/cases/{name}/nginx.conf": data["conf"], **certs, **data.get("files", {})}
    for path, hexed in data.get("binary", {}).items():
        files[path] = list(bytes.fromhex(hexed))
    for path, packed in data.get("gzip", {}).items():
        files[path] = list(gzip.decompress(base64.b64decode(packed)))
    return files


def module_files(cid):
    said = subprocess.run(["docker", "exec", cid, "sh", "-c", MODULE_HEADERS], check=True, capture_output=True, text=True).stdout
    return {path: list(base64.b64decode(head)) for path, head in map(str.split, said.splitlines())}


def request_bytes(r):
    method = r.get("method", "GET")
    head = f"{method} {r['path']} HTTP/{r.get('version', '1.1')}\r\n"
    if r.get("host", "localhost") is not False:
        head += f"Host: {r.get('host', 'localhost')}\r\n"
    head += "".join(f"{n}: {v}\r\n" for n, v in r.get("headers", {}).items())
    head += "".join(f"{n}\r\n" for n in r.get("bare", []))
    return (head + "Connection: close\r\n\r\n").encode("utf-8", "surrogateescape")


def hpack_integer(value, prefix):
    limit = (1 << prefix) - 1
    if value < limit:
        return bytes([value])
    out = [limit]
    value -= limit
    while value >= 128:
        out.append(value % 128 | 128)
        value //= 128
    return bytes(out + [value])


def h2_frame(kind, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def h2_request_bytes(r):
    fields = [(":method", r.get("method", "GET")), (":scheme", "http"), (":path", r["path"])]
    if r.get("host", "localhost") is not False:
        fields.append((":authority", r.get("host", "localhost")))
    fields += list(r.get("headers", {}).items())
    block = b""
    for name, value in fields:
        name, value = name.lower().encode(), value.encode("utf-8", "surrogateescape")
        block += b"\x00" + hpack_integer(len(name), 7) + name + hpack_integer(len(value), 7) + value
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0, b"") + h2_frame(1, 5, 1, block)


H2_STATUS = {0x88: 200, 0x89: 204, 0x8a: 206, 0x8b: 304, 0x8c: 400, 0x8d: 404, 0x8e: 500}


def send_h2(ip, r):
    out, status, body = b"", None, b""
    with connect(ip, None) as s:
        s.sendall(h2_request_bytes(r))
        try:
            while True:
                while len(out) >= 9 and len(out) >= 9 + int.from_bytes(out[:3], "big"):
                    size, kind, flags, stream = int.from_bytes(out[:3], "big"), out[3], out[4], int.from_bytes(out[5:9], "big") & 0x7fffffff
                    payload, out = out[9:9 + size], out[9 + size:]
                    if kind == 4 and not flags & 1:
                        s.sendall(h2_frame(4, 1, 0, b""))
                    if stream != 1:
                        continue
                    if kind == 3:
                        return f"stream reset {int.from_bytes(payload[:4], 'big')}"
                    if kind == 1 and status is None:
                        block = payload[1 + payload[0]:] if flags & 8 else payload
                        block = block[5:] if flags & 0x20 else block
                        status = H2_STATUS.get(block[0]) if block else None
                        if status is None and block[:2] == b"\x48\x03":
                            status = int(block[2:5])
                    if kind == 0:
                        data = payload[1:len(payload) - payload[0]] if flags & 8 else payload
                        body += data
                    if kind in (0, 1) and flags & 1:
                        raise StopIteration
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
        except (TimeoutError, ConnectionResetError, StopIteration):
            pass
    if status is None and out[:7] == b"HTTP/1." and out[9:12].isdigit():
        return f"status {int(out[9:12])}"
    if status is None:
        return f"no answer {out[:60]!r}"
    if status == 200:
        return "body " + body.decode("utf-8", "replace")
    return f"status {status}"


def send_h3(ip, r):
    import asyncio
    from aioquic.asyncio import connect as quic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, StreamReset
    from aioquic.tls import AlertDescription

    alerts = []

    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.h3 = H3Connection(self._quic)
            self.status, self.body, self.done = None, b"", asyncio.Event()
            self.ended = None

        def quic_event_received(self, event):
            if isinstance(event, StreamReset) and event.stream_id == 0:
                self.ended = f"stream reset {event.error_code}"
                self.done.set()
            if isinstance(event, ConnectionTerminated):
                if 0x100 <= event.error_code < 0x200:
                    alerts.append(event.error_code - 0x100)
                self.ended = self.ended or f"connection closed {event.error_code}"
                self.done.set()
            for e in self.h3.handle_event(event):
                if isinstance(e, HeadersReceived) and e.stream_id == 0 and self.status is None:
                    self.status = int(dict(e.headers).get(b":status", b"0"))
                if isinstance(e, DataReceived) and e.stream_id == 0:
                    self.body += e.data
                if isinstance(e, (HeadersReceived, DataReceived)) and e.stream_id == 0 and e.stream_ended:
                    self.done.set()

    async def run():
        config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, verify_mode=ssl.CERT_NONE, server_name=r.get("sni", "localhost") or None)
        async with quic_connect(ip, 8080, configuration=config, create_protocol=Client, wait_connected=True) as client:
            fields = [(b":method", r.get("method", "GET").encode()), (b":scheme", b"https"), (b":path", r["path"].encode("utf-8", "surrogateescape"))]
            if r.get("host", "localhost") is not False:
                fields.append((b":authority", r.get("host", "localhost").encode("utf-8", "surrogateescape")))
            fields += [(n.lower().encode(), v.encode("utf-8", "surrogateescape")) for n, v in r.get("headers", {}).items()]
            client.h3.send_headers(stream_id=client._quic.get_next_available_stream_id(), headers=fields, end_stream=True)
            client.transmit()
            try:
                await asyncio.wait_for(client.done.wait(), 3)
            except TimeoutError:
                pass
            return client.status, client.body, client.ended

    try:
        status, body, ended = asyncio.run(asyncio.wait_for(run(), 6))
    except (TimeoutError, ConnectionError) as e:
        if alerts:
            known = alerts[0] in AlertDescription._value2member_map_
            return f"handshake alert {AlertDescription(alerts[0]).name if known else alerts[0]}"
        return f"no answer over QUIC ({type(e).__name__})"
    if status is None:
        return ended or "no answer over QUIC"
    if status == 200:
        return "body " + body.decode("utf-8", "replace")
    return f"status {status}"


UDP_PROBE = "perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalPort => 9999, Proto => \"udp\") or die; $s->recv($m, 64); open(F, \">/tmp/udp\"); print F $m' &"


def udp_reaches(cid, ip):
    subprocess.run(["docker", "exec", cid, "sh", "-c", "rm -f /tmp/udp; " + UDP_PROBE], check=True)
    for _ in range(30):
        time.sleep(0.1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"twinx-udp", (ip, 9999))
        got = subprocess.run(["docker", "exec", cid, "cat", "/tmp/udp"], capture_output=True, text=True).stdout
        if got == "twinx-udp":
            return True
    return False


def docroot_files(docroot):
    found = set()
    for name in docroot:
        found.add(name)
        parts = name.rstrip("/").split("/")[1:-1]
        found.add("/")
        for i in range(len(parts)):
            found.add("/" + "/".join(parts[:i + 1]) + "/")
    return sorted(found) if docroot else None


def request_json(name, r, docroot=None):
    host = r.get("host", "localhost")
    files = {} if docroot is None else {"files": docroot}
    if r.get("version") == "3":
        authority = {} if host is False else {"authority": host}
        return json.dumps({**files, "scheme": "https", "host": ADDR, "port": 8080, **authority, "method": r.get("method", "GET"), "path": r["path"],
                           "headers": r.get("headers", {}), "version": "HTTP/3.0", "client": CLIENT, "host_header": host is not False, "sni": r.get("sni", "localhost") or None})
    if r.get("version") == "2":
        authority = {} if host is False else {"authority": host}
        return json.dumps({**files, "scheme": "http", "host": ADDR, "port": 8080, **authority, "method": r.get("method", "GET"), "path": r["path"],
                           "headers": r.get("headers", {}), "version": "HTTP/2.0", "client": CLIENT, "host_header": host is not False})
    headers = {**({} if host is False else {"Host": host}), **r.get("headers", {}), "Connection": "close", **dict.fromkeys(r.get("bare", []))}
    unix = {"unix": f"/cases/{name}/{r['unix']}"} if "unix" in r else {"client": CLIENT}
    return json.dumps({**files, "scheme": "https" if "sni" in r else "http", "host": ADDR, "port": 8080, **unix, "method": r.get("method", "GET"), "path": r["path"], "headers": headers,
                       "version": "HTTP/" + r.get("version", "1.1"), "host_header": host is not False, **{key: r[key] for key in ("sni", "resumed_hostname") if key in r}})


def connect_json(c):
    return json.dumps({"scheme": c["scheme"], "host": c["address"], "port": c["port"], **({"client": CLIENT} if c["scheme"] == "stream" else {}), **({"sni": c["sni"]} if "sni" in c else {})})


def wait_port(ip, up, port=8080):
    for _ in range(50):
        try:
            socket.create_connection((ip, port), timeout=0.2).close()
            if up:
                return True
        except OSError:
            if not up:
                return True
        time.sleep(0.1)
    return False


def connect(ip, unix):
    if unix is None:
        return socket.create_connection((ip, 8080), timeout=3)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(str(unix))
    return s


def tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def tls(sock, sni):
    return tls_context().wrap_socket(sock, server_hostname=sni)


def client_hello(sni):
    sent = ssl.MemoryBIO()
    try:
        tls_context().wrap_bio(ssl.MemoryBIO(), sent, server_hostname=sni).do_handshake()
    except ssl.SSLWantReadError:
        pass
    return sent.read()


def exchange(s, data):
    s.sendall(data)
    out = b""
    try:
        while chunk := s.recv(65536):
            out += chunk
    except (TimeoutError, ConnectionResetError, ssl.SSLError):
        pass
    return out


def first_session(ip, context, sni):
    with context.wrap_socket(connect(ip, None), server_hostname=sni) as s:
        exchange(s, f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
        return s.session


def send(ip, data, unix=None, sni=None, resumed_hostname=None):
    context, session = tls_context(), None
    if resumed_hostname is not None:
        try:
            session = first_session(ip, context, resumed_hostname)
        except ssl.SSLError as e:
            return f"no session to resume, first {handshake_alert(e)}"
        if session is None:
            return "no session to resume"
    try:
        plain = connect(ip, unix)
        secured = plain if sni is None else context.wrap_socket(plain, server_hostname=sni, session=session)
    except ssl.SSLError as e:
        return handshake_alert(e)
    with secured as s:
        if session is not None and not s.session_reused:
            print(f"== the server did not resume the session of {resumed_hostname!r} for {sni!r}")
        out = exchange(s, data)
    head, _, body = out.partition(b"\r\n\r\n")
    parts = head.split(b" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        return f"no answer {out[:60]!r}"
    status = int(parts[1])
    if status == 200:
        return "body " + body.decode("utf-8", "replace")
    if 300 <= status < 400:
        location = next((line.split(b":", 1)[1].strip().decode("utf-8", "replace") for line in head.split(b"\r\n")[1:] if line.lower().startswith(b"location:")), None)
        return f"status {status} location {location}"
    return f"status {status}"


def handshake_alert(e):
    return f"handshake alert {(e.reason or '').removeprefix('TLSV1_').removeprefix('SSLV3_').removeprefix('ALERT_').lower()}"


MAIL_GREETING = re.compile(r"(?P<smtp>220) (?P<name>\S+) ESMTP ready|(?P<imap>\* OK) IMAP4 ready|(?P<pop3>\+OK) POP3 ready.*")
MAIL_ASK = {
    "smtp": (b"EHLO client.example\r\n", re.compile(r"250 .*")),
    "imap": (b"a CAPABILITY\r\n", re.compile(r"a (?:OK|NO|BAD)\b.*")),
    "pop3": (b"CAPA\r\n", re.compile(r"\.|-ERR.*")),
}
MAIL_STARTTLS = re.compile(r"250[ -]STARTTLS|\* CAPABILITY .*\bSTARTTLS\b.*|STLS")
MAIL_AUTH = {"smtp": re.compile(r"250[ -]AUTH .*"), "imap": re.compile(r"\* CAPABILITY (?!.*\bLOGINDISABLED\b).*"), "pop3": re.compile(r"SASL .*")}


def mail_shown(protocol, name, secured, starttls):
    return f"mail {protocol}{' ' + name if protocol == 'smtp' else ''} {'over TLS' if secured else 'starttls ' + starttls}"


def mail_said(s, secured):
    with s.makefile("rwb") as f:
        greeting = f.readline().decode("utf-8", "replace").rstrip("\r\n")
        m = MAIL_GREETING.fullmatch(greeting)
        if not m:
            return f"unknown greeting {greeting!r}"
        protocol = next(p for p in MAIL_ASK if m.group(p))
        ask, last = MAIL_ASK[protocol]
        f.write(ask)
        f.flush()
        lines = []
        while not lines or not last.fullmatch(lines[-1]):
            line = f.readline()
            if not line:
                return f"closed after {lines}"
            lines.append(line.decode("utf-8", "replace").rstrip("\r\n"))
    offered = any(MAIL_STARTTLS.fullmatch(line) for line in lines)
    auth = any(MAIL_AUTH[protocol].fullmatch(line) for line in lines)
    if offered and secured or not offered and not auth:
        return f"unexpected capabilities {lines}"
    return mail_shown(protocol, m.group("name"), secured, "off" if not offered else "on" if auth else "only")


def send_mail(c):
    try:
        with socket.create_connection((c["address"], c["port"]), timeout=3) as plain:
            if not c.get("tls"):
                return mail_said(plain, False)
            try:
                secured = tls(plain, None)
            except ssl.SSLError as e:
                return handshake_alert(e)
            with secured as s:
                return mail_said(s, True)
    except OSError as e:
        return f"no mail answer ({type(e).__name__}: {e})"


def send_connect(c):
    out = b""
    try:
        with socket.create_connection((c["address"], c["port"]), timeout=3) as plain:
            try:
                secured = tls(plain, c.get("sni")) if c.get("tls") else plain
            except ssl.SSLError as e:
                return handshake_alert(e)
            with secured as s:
                if c.get("preread"):
                    s.sendall(client_hello(c.get("sni")))
                if "send" in c:
                    s.sendall(c["send"].encode())
                while chunk := s.recv(65536):
                    out += chunk
    except OSError as e:
        if c.get("preread") and out and isinstance(e, ConnectionResetError):
            return "body " + out.decode("utf-8", "replace")
        return f"no close ({type(e).__name__}: {e}) after {out[:60]!r}"
    if out.startswith(b"HTTP/1.1 200 "):
        return "http body " + out.partition(b"\r\n\r\n")[2].decode("utf-8", "replace")
    return "body " + out.decode("utf-8", "replace")


class Uncompilable(Exception):
    pass


def pcre(pattern, text, flags=0):
    try:
        return re.search(re.sub(r"\(\?<(\w+)>", r"(?P<\1>", pattern), text, flags)
    except re.error as e:
        raise Uncompilable(f"harness error: Python re cannot compile {pattern!r} to expand captures: {e}") from e


def captures(answer, r):
    named, numbered = {}, {}
    host = re.sub(r":[^:\]]*$", "", str(r.get("host") or "").lower())
    name = (answer.get("server") or {}).get("name") or ""
    if name.startswith("~"):
        m = pcre(name[1:], host)
        if m:
            named.update(m.groupdict())
            numbered = dict(enumerate(m.groups(), 1))
    args = (answer.get("location") or {}).get("args") or []
    if len(args) == 2 and args[0] in ("~", "~*"):
        m = pcre(args[1], r["path"].split("?", 1)[0], re.I if args[0] == "~*" else 0)
        if m:
            named.update(m.groupdict())
            numbered = dict(enumerate(m.groups(), 1))

    def value(m):
        if m.group(2):
            return numbered.get(int(m.group(2))) or ""
        key = m.group(1) or m.group(3)
        return named[key] if key in named else m.group(0)
    return value


def twinx_answer(answer, conf, r):
    if answer.get("error"):
        if answer["error"]["message"].startswith("nginx resets the HTTP/2 stream with PROTOCOL_ERROR"):
            return "stream reset 1"
        return "error " + answer["error"]["message"]
    if answer.get("handshake"):
        return f"handshake alert {answer['handshake']}"
    if answer.get("status") is not None:
        return f"status {answer['status']}"
    followed = answer.get("answer")
    if followed is not None and followed["status"] == 200 and followed["text"] is not None:
        return "body " + followed["text"]
    if followed is not None and followed["status"] != 200:
        status = followed["status"]
        if status is None:
            return f"static file in location {(answer.get('location') or {}).get('args')}"
        if 300 <= status < 400 and followed.get("location") is not None:
            to = followed["location"]
            if to.startswith("/"):
                to = f"http://{r.get('host', 'localhost')}:8080{to}"
            return f"status {status} location {to}"
        return f"status {status}"
    lines = conf.splitlines()
    chosen = answer.get("location") or answer.get("server") or {}
    line = chosen.get("line")
    for text in lines[line - 1 if line else 0:]:
        m = RETURN.search(text)
        if m:
            text = m.group(1)
            if "$" not in text:
                return "body " + text
            try:
                return "body " + VARIABLE.sub(captures(answer, r), text)
            except Uncompilable as e:
                return str(e)
    return f"chosen line {line} without return 200"


PASSED = re.compile(r"(http default|mail) server .*:(\d+)$")
SMTP_NAME = re.compile(r"^\s*server_name (\S+);", re.M)


def passed_answer(answer, conf):
    m = PASSED.match((answer.get("steps") or [""])[-1])
    if not m:
        return None
    text = "\n".join(conf.splitlines()[int(m.group(2)) - 1:])
    found = (RETURN if m.group(1) == "http default" else SMTP_NAME).search(text)
    if not found:
        return f"{m.group(0)} without a text to compare"
    return "http body " + found.group(1) if m.group(1) == "http default" else f"body 220 {found.group(1)} ESMTP ready\r\n"


def connect_answer(answer, conf):
    if answer.get("error"):
        return "error " + answer["error"]["message"]
    if answer.get("handshake"):
        return f"handshake alert {answer['handshake']}"
    text = (answer.get("answer") or {}).get("text")
    if text is not None:
        return "body " + text
    passed = passed_answer(answer, conf)
    if passed is not None:
        return passed
    left = ", ".join(s["name"] for s in answer["not_evaluated"])
    return f"no text for the server at line {(answer.get('server') or {}).get('line')}, not evaluated: {left or '-'}"


def mail_answer(answer, conf):
    if answer.get("error"):
        return "error " + answer["error"]["message"]
    settings = collections.defaultdict(list)
    for s in answer["settings"]:
        settings[s["name"]].append(s["value"])
    listens = {}
    for value in settings["listen"]:
        address, *parameters = value.split()
        address = address if ":" in address else f"*:{address}"
        listens[address.replace("*:", "0.0.0.0:")] = parameters
    server = answer["server"]
    if server["address"] not in listens:
        return f"no listen for {server['address']} in the settings"
    secured = "ssl" in listens[server["address"]] or settings["ssl"] == ["on"]
    name = None
    for text in conf.splitlines()[server["line"]:]:
        if re.match(r"\s*server\s*\{", text):
            break
        if m := re.match(r"\s*server_name\s+([^\s;]+);", text):
            name = m.group(1)
            break
    return mail_shown(settings["protocol"][0], name or "(no server_name in the case)", secured, (settings["starttls"] or ["off"])[0])


def request_label(name, i, r):
    return f"{name} request {i + 1} ({r.get('method', 'GET')} {r['path']!r} HTTP/{r.get('version', '1.1')} Host {r.get('host', 'localhost')!r}{' with lines ' + repr(r['bare']) if 'bare' in r else ''}{' on unix:' + r['unix'] if 'unix' in r else ''}{(' over TLS with SNI ' + repr(r['sni']) if r['sni'] else ' without SNI') if 'sni' in r else ''}{' resuming a session of ' + repr(r['resumed_hostname']) if 'resumed_hostname' in r else ''})"


def connect_label(name, i, c):
    how = " over TLS" if c.get("tls") else " sending a ClientHello" if c.get("preread") else ""
    secured = f"{how} {'with SNI ' + repr(c['sni']) if 'sni' in c else 'without SNI'}" if how else ""
    return f"{name} connect {i + 1} ({c['scheme']} {c['address']}:{c['port']}{secured})"


def check(binary, host, minor, paths):
    out = subprocess.run([binary, "check", f"--host={host}", minor, "/cases", *map(str, paths)], check=True, capture_output=True, text=True).stdout
    return {pathlib.Path(line.split("\t", 1)[0]).stem: json.loads(line.split("\t", 1)[1]) for line in out.splitlines()}


def main():
    args = sys.argv[1:]
    strict = "--strict" in args
    args = [a for a in args if a != "--strict"]
    binary = args[0]
    only = set(args[1:])
    versions = [line.split() for line in subprocess.run([binary, "versions"], check=True, capture_output=True, text=True).stdout.splitlines()]
    others = [v[0] for v in versions if only and v[0] not in only]
    if only:
        versions = [v for v in versions if v[0] in only]
    cases = {path.stem: load(path) for path in sorted(CASES.glob("*.toml"))}
    work = pathlib.Path(tempfile.mkdtemp())
    work.chmod(0o755)
    certs = make_certs(work)
    root = work / "cases"
    root.mkdir()
    root.chmod(0o777)
    for name, data in cases.items():
        d = root / name
        d.mkdir()
        d.chmod(0o777)
        (d / "nginx.conf").write_text(data["conf"])
        files = case_files(name, data, certs)
        for path, text in data.get("files", {}).items():
            target = d / "root" / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        for path in [*data.get("binary", {}), *data.get("gzip", {})]:
            target = d / "root" / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bytes(files[path]))
        for path, text in data.get("docroot", {}).items():
            target = d / "root" / path.lstrip("/")
            if path.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        for path, when in data.get("mtime", {}).items():
            os.utime(d / "root" / path.lstrip("/"), (when, when))
        if data.get("mtime"):
            (work / f"{name}.mtime").write_text("".join(f"{path}\t{when}\n" for path, when in data["mtime"].items()))
        for minor, given in data.get("args", {}).items():
            (d / f"args-{minor}").write_text("".join(f"{a}\n" for a in given))
        write_args(work, name, data)
        write_globals(work, name, data)
        write_taken(work, name, data)
        write_unresolved(work, name, data)
        write_missing_dirs(work, name, data)
        write_hostname(work, name, data)
        if "hostname" in data:
            (d / "hostname").write_text(data["hostname"])
        if "taken" in data:
            (d / "taken").write_text("".join(f"{p}\n" for p in data["taken"]))
        if "globals" in data:
            (d / "globals").write_text(data["globals"])
        (work / f"{name}.json").write_text(json.dumps(files))
        for i, r in enumerate(data.get("request", [])):
            (work / f"{name}.request{i}.json").write_text(request_json(name, r, docroot_files(data.get("docroot", {}))))
        for i, c in enumerate(data.get("connect", [])):
            (work / f"{name}.connect{i}.json").write_text(connect_json(c))
    hostnames = sorted({data["hostname"] for data in cases.values() if "hostname" in data})
    failures = []
    beyond = []
    start_diffs = {}
    skipped = collections.Counter()
    started = time.monotonic()
    subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True)
    subprocess.run(["docker", "network", "create", "--subnet", SUBNET, "--gateway", CLIENT, NETWORK], check=True, capture_output=True)
    for minor, tag in versions:
        image = "nginx:" + tag.removeprefix("release-")
        cid = subprocess.run(["docker", "run", "-d", "--rm", "--network", NETWORK, "--ip", ADDR, "-v", f"{root}:/cases", "-v", f"{work / 'certs'}:/certs:ro", image, "sleep", "3600"],
                             check=True, capture_output=True, text=True).stdout.strip()
        helpers = []
        named = {}
        try:
            for i, hostname in enumerate(hostnames):
                at = NAMED_ADDR.format(NAMED_FROM + i)
                named[hostname] = (subprocess.run(["docker", "run", "-d", "--rm", "--network", NETWORK, "--ip", at, "--hostname", hostname, "-v", f"{root}:/cases", "-v", f"{work / 'certs'}:/certs:ro", image, "sleep", "3600"],
                                                  check=True, capture_output=True, text=True).stdout.strip(), at)
            for _ in range(SHARDS - 1):
                helpers.append(subprocess.run(["docker", "run", "-d", "--rm", "--network", NETWORK, "-v", f"{root}:/cases", "-v", f"{work / 'certs'}:/certs:ro", image, "sleep", "3600"],
                                              check=True, capture_output=True, text=True).stdout.strip())
            built = subprocess.run(["docker", "exec", cid, "sh", "-c", NGINX_VERSION], capture_output=True, text=True).stdout
            print(f"== nginx -V at {minor} ({image})\n{built.rstrip()}")
            if any(r.get("version") == "3" for data in cases.values() for r in data.get("request", [])):
                print(f"== udp at {minor}: runner to {ADDR}:9999 {'reaches the container' if udp_reaches(cid, ADDR) else 'does not reach the container'}")
            subprocess.run(["docker", "exec", cid, "sh", "-c", NGINX_LOOP, "sh", minor, ""], check=True)
            for hostname, (c, _) in named.items():
                subprocess.run(["docker", "exec", c, "sh", "-c", NGINX_LOOP, "sh", minor, hostname], check=True)
            starting = [n for n in cases if (root / n / f"nginx-{minor}.rc").read_text().strip() == "0"]
            shards = [[n for n in starting if ADDR in cases[n]["conf"]]] + [[] for _ in range(SHARDS - 1)]
            for n in (n for n in starting if ADDR not in cases[n]["conf"] and "hostname" not in cases[n]):
                min(shards, key=len).append(n)
            shards += [[n for n in starting if cases[n].get("hostname") == hostname] for hostname in named]
            runs = [subprocess.Popen(["docker", "exec", c, "sh", "-c", START_LOOP, "sh", minor] + [f"/cases/{n}/" for n in shard])
                    for c, shard in zip([cid, *helpers, *(c for c, _ in named.values())], shards)]
            for run in runs:
                if run.wait():
                    raise subprocess.CalledProcessError(run.returncode, run.args[:4])
            waits = {}
            starts = {}
            for name in cases:
                report = start_report(root, name, minor)
                if report is None:
                    continue
                how, lines = report
                starts[name] = lines
                waits[how] = waits.get(how, 0) + 1
                loud = [line for line in lines if not line.startswith("[notice]")]
                if loud or how not in ("workers", "settled"):
                    print(f"START {how}  {minor}  {name}  {'; '.join(loud)}".rstrip())
            print(f"== start at {minor}: " + ", ".join(f"{how} {n}" for how, n in sorted(waits.items())))
            logs = [(root / name / f"start-{minor}.log").read_text(errors="replace") for name in cases if (root / name / f"start-{minor}.log").exists()]
            said = subprocess.run(["docker", "exec", cid, "sh", "-c", HOST_INPUTS], check=True, capture_output=True, text=True).stdout
            host, read = host_inputs(said, logs)
            print(f"== host at {minor}: {host} (open_files from {'getrlimit(RLIMIT_NOFILE) in the start log' if read else 'ulimit -Sn'})")
            modules = module_files(cid)
            for name, data in cases.items():
                if "load_module" in data["conf"]:
                    (work / f"{name}.json").write_text(json.dumps({**modules, **case_files(name, data, certs)}))
            twinx = check(binary, host, minor, [work / f"{n}.json" for n in cases])
            start_diffs[minor] = []
            for name, lines in starts.items():
                nginx_only, twinx_only = start_diff(lines, twinx[name], name)
                if nginx_only or twinx_only:
                    start_diffs[minor].append(name)
                    print(f"START-DIFF  {minor}  {name}\n  nginx: {'; '.join(nginx_only) or '-'}\n  twinx: {'; '.join(twinx_only) or '-'}")
                    if strict and not twinx[name]["refused"]:
                        failures.append(f"{name} at {minor} ({image}): start lines differ\n  nginx: {'; '.join(nginx_only) or '-'}\n  twinx: {'; '.join(twinx_only) or '-'}")
            print(f"== start compare at {minor}: {len(start_diffs[minor])} of {len(starts)} started cases differ")
            for name, data in cases.items():
                nginx_out = (root / name / f"nginx-{minor}.out").read_text()
                nginx_rc = (root / name / f"nginx-{minor}.rc").read_text().strip()
                nginx_ok = nginx_rc == "0"
                answer = twinx[name]
                twinx_ok = not answer["refused"]
                first = None if nginx_ok else refusal(logged(nginx_out, name))
                nginx_said = first[0] if first else None
                twinx_said = (answer.get("error") or {}).get("message")
                if nginx_ok != twinx_ok:
                    why = f"nginx {'accepts' if nginx_ok else 'refuses'}, twinx {'accepts' if twinx_ok else 'refuses'}"
                elif not nginx_ok and twinx_said and twinx_said != nginx_said:
                    why = "both refuse with different messages"
                else:
                    why = None
                found = details(name, nginx_ok, nginx_out, answer)
                expected = expected_difference(data, minor)
                if why and not expected:
                    failures.append(f"{name} at {minor} ({image}): {why}\n  nginx: {nginx_said or nginx_out.strip()}\n  twinx: {twinx_said}")
                elif expected and not why:
                    failures.append(f"{name} at {minor} ({image}): nginx and twinx agree now; remove {minor} from differs")
                elif expected and (sides := outcomes(nginx_rc, first, answer, found, name)) != expected:
                    failures.append(f"{name} at {minor} ({image}): {other_difference(expected, *sides)}")
                if not why:
                    for kind, nginx_side, twinx_side in found:
                        beyond.append((kind, name, minor))
                        print(f"BEYOND {kind}  {minor}  {name}\n  nginx: {nginx_side}\n  twinx: {twinx_side}")
                        if strict:
                            failures.append(f"{name} at {minor} ({image}): {kind} differ\n  nginx: {nginx_side}\n  twinx: {twinx_side}")
                said = next((line.split("] ", 1)[-1] for line in nginx_out.splitlines() if any(f"[{level}]" in line for level in ("warn", "error", "crit", "emerg"))), "")
                print(f"{'DIFF' if why else 'same'}{' (expected: ' + data.get('reason', '') + ')' if why and expected else ''}  {minor}  {name}  {said}".rstrip())
                requests = data.get("request", [])
                connects = data.get("connect", [])
                if not requests and not connects:
                    continue
                if not nginx_ok and not twinx_ok and not why:
                    print(f"skipped  {minor}  {name} {'requests' if requests else 'connects'}  nginx and twinx both refuse")
                    skipped[name] += 1
                    continue
                if not nginx_ok:
                    failures.append(f"{name} at {minor} ({image}): nginx -t refuses, {'requests' if requests else 'connects'} not sent")
                    continue
                conf = f"/cases/{name}/nginx.conf"
                own, ip = named.get(data.get("hostname"), (cid, ADDR))
                subprocess.run(["docker", "exec", own, "sh", "-c", f'rm -f /cases/{name}/*.sock; if [ -d /cases/{name}/root ]; then cp -r --preserve=timestamps /cases/{name}/root/. /; fi; nginx -c {conf} $(cat /cases/{name}/args-{minor} 2>/dev/null)'], check=True)
                port = 8080 if requests else connects[0]["port"]
                if not wait_port(ip, True, port):
                    failures.append(f"{name} at {minor} ({image}): nginx did not listen on {port}")
                    continue
                out = subprocess.run([binary, "explain", minor, conf, str(work / f"{name}.json")] + [str(work / f"{name}.request{i}.json") for i in range(len(requests))]
                                     + [str(work / f"{name}.connect{i}.json") for i in range(len(connects))],
                                     check=True, capture_output=True, text=True).stdout
                explained = [json.loads(line.split("\t", 1)[1]) for line in out.splitlines()]
                asked = [(request_label(name, i, r), r) for i, r in enumerate(requests)] + [(connect_label(name, i, c), c) for i, c in enumerate(connects)]
                for (label, r), answer in zip(asked, explained):
                    if "scheme" in r and "hostname" in data:
                        r = {**r, "address": ip}
                    got = send_mail(r) if r.get("scheme") == "mail" else send_connect(r) if "scheme" in r else send_h3(ip, r) if r.get("version") == "3" else send_h2(ip, r) if r.get("version") == "2" else send(ip, request_bytes(r), root / name / r["unix"] if "unix" in r else None, r.get("sni"), r.get("resumed_hostname"))
                    said = mail_answer(answer, data["conf"]) if r.get("scheme") == "mail" else connect_answer(answer, data["conf"]) if "scheme" in r else twinx_answer(answer, data["conf"], r)
                    why = got != said
                    expected = expected_difference(r, minor)
                    if why and not expected:
                        failures.append(f"{label} at {minor} ({image}): nginx {got}, twinx {said}")
                    elif expected and not why:
                        failures.append(f"{label} at {minor} ({image}): nginx and twinx agree now; remove {minor} from differs")
                    elif expected and (got, said) != expected:
                        failures.append(f"{label} at {minor} ({image}): {other_difference(expected, got, said)}")
                    print(f"{'DIFF' if why else 'same'}{' (expected: ' + r.get('reason', '') + ')' if why and expected else ''}  {minor}  {label}  nginx {got}  twinx {said}")
                subprocess.run(["docker", "exec", own, "nginx", "-c", conf, "-s", "stop"], check=True, capture_output=True)
                wait_port(ip, False, port)
        finally:
            subprocess.run(["docker", "rm", "-f", cid, *helpers, *(c for c, _ in named.values())], capture_output=True)
    never = [name for name in cases if name in skipped and skipped[name] == len(versions)]
    for minor in others:
        if never:
            answers = check(binary, host, minor, [work / f"{n}.json" for n in never])
            never = [name for name in never if answers[name]["refused"]]
    for name in never:
        failures.append(f"{name}: {'requests' if cases[name].get('request') else 'connects'} sent at no minor, the configuration is refused at every one")
    if beyond:
        print("\nDifferences beyond accept, refuse and the first message" + ("" if strict else " (reported, not failing; --strict fails on them)"))
        for kind in ("line", "message", "warnings"):
            cases_of = sorted({n for k, n, _ in beyond if k == kind})
            print(f"  {kind}: {len(cases_of)} cases, {sum(1 for k, _, _ in beyond if k == kind)} case-minors: {' '.join(cases_of)}")
    if start_diffs:
        print("\nStart lines (warn and above, and the start notices twinx models) against the twinx start list, warnings and conflicts" + ("" if strict else " (reported, not failing; --strict fails on them)"))
        for minor, names in start_diffs.items():
            print(f"  {minor}: {len(names)} cases differ{': ' + ' '.join(sorted(names)) if names else ''}")
    if failures:
        print("\n" + "\n".join(failures))
        sys.exit(1)
    print(f"\n{len(cases)} cases agree with nginx at {len(versions)} minors in {time.monotonic() - started:.0f} s")


if __name__ == "__main__":
    main()
