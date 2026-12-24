import json, os, select, socket, ssl, sys, time


def run(port, count, seconds, close, path):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    ask = f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{'Connection: close' + chr(13) + chr(10) if close else ''}\r\n".encode()
    poll = select.epoll()
    slots = {}
    now = time.monotonic
    out = {"total": [], "handshake": [], "request": [], "gap": [], "events": [], "served": [], "errors": 0}
    last = [None] * count

    def open_(i):
        raw = socket.socket()
        raw.setblocking(False)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.connect_ex(("127.0.0.1", port))
        s = context.wrap_socket(raw, server_hostname="localhost", do_handshake_on_connect=False)
        slots[s.fileno()] = [s, i, 0, now(), 0, 1, 0]
        poll.register(s.fileno(), select.EPOLLOUT)

    def again(fd):
        gone = slots.pop(fd)
        s, i = gone[:2]
        out["served"].append([now(), gone[6]])
        poll.unregister(fd)
        s.close()
        open_(i)

    began = now()
    for i in range(count):
        open_(i)
    while now() - began < seconds:
        for fd, _ in poll.poll(0.1):
            c = slots[fd]
            s = c[0]
            try:
                if c[2] == 0:
                    s.do_handshake()
                    c[2], c[4] = 1, now()
                    out["handshake"].append(c[4] - c[3])
                    s.send(ask)
                    poll.modify(fd, select.EPOLLIN)
                    continue
                data = s.recv(4096)
                if not data:
                    raise OSError
                t = now()
                out["request"].append(t - c[4])
                if last[c[1]]:
                    out["gap"].append(t - last[c[1]])
                    if t - last[c[1]] > 0.005:
                        fresh = c[5]
                        out["events"].append([last[c[1]], t, fresh, c[3], c[4]])
                c[5] = 0
                c[6] += 1
                last[c[1]] = t
                if close:
                    out["total"].append(t - c[3])
                    again(fd)
                else:
                    c[4] = t
                    s.send(ask)
            except ssl.SSLWantReadError:
                poll.modify(fd, select.EPOLLIN)
            except ssl.SSLWantWriteError:
                poll.modify(fd, select.EPOLLOUT)
            except OSError:
                out["errors"] += 1
                again(fd)
    return out


def burst(port, count, rounds, path, start):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    ask = f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
    out = {"total": [], "handshake": [], "request": [], "gap": [], "errors": 0}
    for n in range(rounds):
        time.sleep(max(0, start + n * 0.3 - time.monotonic()))
        poll, slots = select.epoll(), {}
        t0 = time.monotonic()
        for _ in range(count):
            raw = socket.socket()
            raw.setblocking(False)
            if len(sys.argv) > 7 and sys.argv[7] == "1":
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.connect_ex(("127.0.0.1", port))
            s = context.wrap_socket(raw, server_hostname="localhost", do_handshake_on_connect=False)
            slots[s.fileno()] = [s, 0, 0]
            poll.register(s.fileno(), select.EPOLLOUT)
        left = count
        while left and time.monotonic() < t0 + 0.28:
            for fd, _ in poll.poll(0.05):
                c = slots[fd]
                try:
                    if c[1] == 0:
                        c[0].do_handshake()
                        c[1], c[2] = 1, time.monotonic()
                        out["handshake"].append(c[2] - t0)
                        c[0].send(ask)
                        poll.modify(fd, select.EPOLLIN)
                    else:
                        c[0].recv(4096)
                        t = time.monotonic()
                        out["request"].append(t - c[2])
                        out["total"].append(t - t0)
                        poll.unregister(fd)
                        left -= 1
                except ssl.SSLWantReadError:
                    poll.modify(fd, select.EPOLLIN)
                except OSError:
                    out["errors"] += 1
                    poll.unregister(fd)
                    left -= 1
        for c in slots.values():
            c[0].close()
    return out


def main():
    start = time.monotonic() + 0.4
    port, count, seconds, processes, close, path = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4]), sys.argv[5] == "1", sys.argv[6]
    pipes = []
    for i in range(processes):
        r, w = os.pipe()
        if os.fork() == 0:
            os.close(r)
            with os.fdopen(w, "w") as f:
                mine = count // processes + (i < count % processes)
                json.dump(burst(port, mine, int(seconds / 0.3), path, start) if sys.argv[5] == "2" else run(port, mine, seconds, close, path), f)
            os._exit(0)
        os.close(w)
        pipes.append(r)
    got = [json.load(os.fdopen(r)) for r in pipes]
    result = {"requests": sum(len(g["request"]) for g in got), "errors": sum(g["errors"] for g in got)}
    result["rps"] = round(result["requests"] / seconds, 1)
    for k in ("total", "handshake", "request", "gap"):
        v = sorted(x * 1000 for g in got for x in g[k])
        if v:
            result[k] = {"mean": round(sum(v) / len(v), 3), **{f"p{p}": round(v[min(len(v) - 1, int(len(v) * p / 100))], 3) for p in (50, 90, 99)}, "max": round(v[-1], 3),
                         "over5": sum(x > 5 for x in v), "over5_sum": round(sum(x for x in v if x > 5)), "over20": sum(x > 20 for x in v), "over40": sum(x > 40 for x in v)}
    result["events"] = [e for g in got for e in g.get("events", [])]
    served = [n for g in got for _, n in g.get("served", [])]
    times = sorted(at for g in got for at, _ in g.get("served", []))
    result["spread_ms"] = [round((times[k + count - 1] - times[k]) * 1000, 1) for k in range(0, len(times) - count + 1, count)]
    result["closed_after_1000"] = sum(n == 1000 for n in served)
    result["closed_after_fewer"] = sum(n < 1000 for n in served)
    result["closed_after_more"] = sum(n > 1000 for n in served)
    print(json.dumps(result))


main()
