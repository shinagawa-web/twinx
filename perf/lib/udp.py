"""An upstream that sends each datagram back, and the load for it.

    python3 /perf/udp.py serve <port>
    python3 /perf/udp.py load <port> <clients> <seconds> <processes>

Each client sends a datagram of 100 bytes and waits for it to come back before the next. One
that is not back within a second is an error, and is sent again. The load prints one JSON line.
"""

import json
import os
import select
import socket
import sys
import time

SIZE = 100
LOST = 1


def bound(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", port))
    return s


def serve(port):
    sockets = [bound(port) for _ in range(2)]
    print("ready", flush=True)
    s = sockets[0] if os.fork() else sockets[1]
    while True:
        data, client = s.recvfrom(2048)
        s.sendto(data, client)


def client(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", port))
    return s


def message(n):
    return n.to_bytes(8, "big") + b"u" * (SIZE - 8)


def probe(port):
    with client(port) as s:
        s.settimeout(5)
        s.send(message(1))
        data = s.recv(2048)
    return {"echoed": len(data), "same": data == message(1)}


def clients(port, count, seconds):
    poll, socks, sent = select.epoll(), {}, {}
    latencies, errors, n = [], 0, 0
    started = time.monotonic()
    for _ in range(count):
        s = client(port)
        s.setblocking(False)
        socks[s.fileno()] = s
        poll.register(s.fileno(), select.EPOLLIN)
        n += 1
        s.send(message(n))
        sent[s.fileno()] = n, time.monotonic()
    end, look = started + seconds, started + LOST
    while (now := time.monotonic()) < end:
        again = []
        for fd, _ in poll.poll(0.1):
            try:
                data = socks[fd].recv(2048)
            except OSError:
                errors += 1
                again.append(fd)
                continue
            number, at = sent[fd]
            if data == message(number):
                latencies.append(time.monotonic() - at)
                again.append(fd)
        if now > look:
            look = now + 0.1
            late = [fd for fd, (_, at) in sent.items() if now - at > LOST and fd not in again]
            errors += len(late)
            again += late
        for fd in again:
            n += 1
            sent[fd] = n, time.monotonic()
            try:
                socks[fd].send(message(n))
            except OSError:
                errors += 1
    return latencies, errors, time.monotonic() - started


def load(port, count, seconds, processes):
    pipes = []
    for i in range(processes):
        r, w = os.pipe()
        if os.fork() == 0:
            os.close(r)
            with os.fdopen(w, "w") as out:
                json.dump(clients(port, count // processes + (i < count % processes), seconds), out)
            os._exit(0)
        os.close(w)
        pipes.append(r)
    results = [json.load(os.fdopen(r)) for r in pipes]
    latencies = sorted(l for r in results for l in r[0])
    at = lambda q: round(latencies[int(len(latencies) * q)] * 1000, 3) if latencies else 0
    print(json.dumps({"requests": len(latencies), "rps": round(len(latencies) / max(r[2] for r in results), 1),
                      "p50_ms": at(.5), "p90_ms": at(.9), "p99_ms": at(.99), "max_ms": at(.99999),
                      "socket_errors": sum(r[1] for r in results), "bad_status": 0}))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        load(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]))
