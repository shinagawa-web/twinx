"""The FastCGI, uwsgi and gRPC servers behind the scenarios of scenarios/backends.py.

    python3 /perf/app_backends.py <FastCGI port> <uwsgi port> <gRPC port> <directory>

Prints a line once all of them listen. FastCGI and uwsgi are answered by three processes
each, with answers made beforehand, so that they are not the limit. FastCGI answers as
PHP-FPM does: no Content-Length, records of 8 KB, and X-Requests, how many requests came on
the connection. uwsgi closes the connection after each answer, as uWSGI does. A path with
/64k in it is answered with 64 KB, any other with 100 bytes. gRPC is an nginx that answers
100 bytes and the trailer grpc-status over HTTP/2.
"""

import os
import select
import socket
import struct
import subprocess
import sys
import time

FASTCGI, UWSGI, GRPC, DIRECTORY = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
PROCESSES = 3
PIECE = 8184
SMALL, LARGE = b"f" * 100, b"f" * (64 << 10)

GRPC_CONF = f"""daemon off;
pid {DIRECTORY}/nginx.pid;
error_log {DIRECTORY}/error.log warn;
worker_processes 2;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    client_body_temp_path {DIRECTORY}/client_body_temp;
    proxy_temp_path {DIRECTORY}/proxy_temp;
    fastcgi_temp_path {DIRECTORY}/fastcgi_temp;
    uwsgi_temp_path {DIRECTORY}/uwsgi_temp;
    scgi_temp_path {DIRECTORY}/scgi_temp;
    server {{
        listen 127.0.0.1:{GRPC} reuseport;
        http2 on;
        keepalive_requests 1000000000;
        default_type application/grpc;
        location = /_status {{ stub_status; }}
        location / {{ add_trailer grpc-status 0; return 200 "{'g' * 100}"; }}
    }}
}}
"""


def records(kind, data):
    return b"".join(struct.pack(">BBHHBB", 1, kind, 1, len(piece), 0, 0) + piece
                    for piece in (data[i:i + PIECE] for i in range(0, len(data), PIECE)))


END = struct.pack(">BBHHBBIB3x", 1, 3, 1, 8, 0, 0, 0, 0)
REST = {body: records(6, body) + END for body in (SMALL, LARGE)}
UWSGI_ANSWER = {body: b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n"
                      b"X-Answered-By: uwsgi\r\n\r\n%s" % (len(body), body) for body in (SMALL, LARGE)}

SESSION = (b"Set-Cookie: PHPSESSID=5f2d8c0b7a9e4e61b3c4d5e6f7; path=/\r\nExpires: Thu, 19 Nov 1981 08:52:00 GMT\r\n"
           b"Cache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\n")


def body_for(request):
    return LARGE if b"/64k" in request else SMALL


def fastcgi(data, count):
    """The answer to the request at the start of data and whether to close, or None until all of it is there."""
    at = 0
    while len(data) >= at + 8:
        length = data[at + 4] << 8 | data[at + 5]
        if data[at + 1] == 5 and not length:
            session = SESSION if b"/session" in data else b""
            head = records(6, b"X-Powered-By: PHP/8.4.1\r\nX-Requests: %d\r\n" % count + session +
                              b"Content-type: text/html; charset=UTF-8\r\n\r\n")
            return head + REST[body_for(data)], not data[10] & 1
        at += 8 + length + data[at + 6]
    return None


def uwsgi(data, count):
    if len(data) < 4 or len(data) < 4 + (data[1] | data[2] << 8):
        return None
    return UWSGI_ANSWER[body_for(data)], True


def listen(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("127.0.0.1", port))
    s.listen(4096)
    s.setblocking(False)
    return s


class Connection:
    def __init__(self, sock):
        self.sock, self.data, self.count, self.out, self.close = sock, b"", 0, b"", False


def serve(listener, answer):
    poll, connections, accepting = select.epoll(), {}, listener.fileno()
    poll.register(accepting, select.EPOLLIN)
    while True:
        for fd, _ in poll.poll():
            if fd == accepting:
                try:
                    while True:
                        s = listener.accept()[0]
                        s.setblocking(False)
                        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        connections[s.fileno()] = Connection(s)
                        poll.register(s.fileno(), select.EPOLLIN)
                except BlockingIOError:
                    continue
            c = connections[fd]
            try:
                if c.out:
                    c.out = c.out[c.sock.send(c.out):]
                    if not c.out:
                        poll.modify(fd, select.EPOLLIN)
                else:
                    got = c.sock.recv(65536)
                    if not got:
                        raise ConnectionResetError
                    c.data += got
                    made = answer(c.data, c.count + 1)
                    if made is None:
                        continue
                    c.data, c.count = b"", c.count + 1
                    out, c.close = made
                    c.out = out[c.sock.send(out):]
                    if c.out:
                        poll.modify(fd, select.EPOLLOUT)
                if c.close and not c.out:
                    raise ConnectionResetError
            except BlockingIOError:
                pass
            except OSError:
                del connections[fd]
                c.sock.close()


def main():
    for port, answer in ((FASTCGI, fastcgi), (UWSGI, uwsgi)):
        for listener in [listen(port) for _ in range(PROCESSES)]:
            if os.fork() == 0:
                serve(listener, answer)
            listener.close()
    os.makedirs(DIRECTORY, exist_ok=True)
    with open(f"{DIRECTORY}/nginx.conf", "w") as f:
        f.write(GRPC_CONF)
    nginx = subprocess.Popen(["/usr/sbin/nginx", "-c", f"{DIRECTORY}/nginx.conf", "-e", f"{DIRECTORY}/error.log"])
    while True:
        try:
            socket.create_connection(("127.0.0.1", GRPC), timeout=1).close()
            break
        except OSError:
            if nginx.poll() is not None:
                raise SystemExit("the gRPC upstream did not start")
            time.sleep(0.05)
    print("ready", flush=True)
    nginx.wait()


if __name__ == "__main__":
    main()
